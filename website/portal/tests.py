"""Run with: SITE_PRACTICE=1 python manage.py test"""
import base64
import hashlib
import hmac
import io
import json
import re
import tarfile
import time
from datetime import timedelta
from unittest import mock

from django.core import mail
from django.core.management import CommandError, call_command
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import billing, twostep
from .models import Attempt, BackupCode, Command, Incident, JoinCode, Server, Subscription, User, fingerprint

PASSWORD = "a long enough sentence"
TOKEN = "t" * 64


class Base(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("one@example.com", PASSWORD)
        User.objects.update(confirmed=True)
        self.client.force_login(self.user)

    def plan(self, user=None, plan="solo", status="active", **more):
        return Subscription.objects.update_or_create(user=user or self.user, defaults={"plan": plan, "status": status, **more})[0]

    def server(self, user=None, token=TOKEN, **more):
        return Server.objects.create(**{"user": user or self.user, "name": "Shop", "token": fingerprint(token), "seen": timezone.now(), "may_act": True, **more})

    def call(self, name, body, token=None):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return self.client_class().post(reverse(name), json.dumps(body), content_type="application/json", headers=headers)


class Accounts(Base):
    def test_sign_up_and_choose(self):
        browser = self.client_class()
        reply = browser.post("/signup?plan=team", {"email": "New@Example.com", "password": PASSWORD})
        self.assertRedirects(reply, "/confirm")
        new = User.objects.get(email="new@example.com")
        self.assertNotIn(PASSWORD, new.password)
        for path in ("/plans/solo/choose", "/plans/solo/practice", "/servers/add"):  # nothing that matters before the address is checked
            self.assertRedirects(browser.post(path, {"name": "Shop"}), "/confirm")
        self.assertFalse(Subscription.objects.exists() or JoinCode.objects.exists())
        self.assertEqual(mail.outbox[0].to, ["new@example.com"])
        link = "/" + mail.outbox[0].body.split("://")[1].split("\n")[0].split("/", 1)[1]
        self.assertContains(self.client_class().get(link), "new@example.com")
        new.refresh_from_db()
        self.assertFalse(new.confirmed)  # a mail program that only opens the link confirms nothing
        self.assertRedirects(browser.post(link), "/plans#team", fetch_redirect_response=False)
        new.refresh_from_db()
        self.assertTrue(new.confirmed)

    def test_false_and_old_links(self):
        User.objects.update(confirmed=False)
        self.client.post("/confirm")
        link = "/" + mail.outbox[0].body.split("://")[1].split("\n")[0].split("/", 1)[1]
        self.assertEqual(self.client.post(link[:-3] + "xyz").status_code, 400)
        with mock.patch("django.core.signing.time.time", return_value=time.time() + 86500):
            self.assertEqual(self.client.post(link).status_code, 400)
        User.objects.update(email="changed@example.com")
        self.client.post(link)
        self.assertFalse(User.objects.get().confirmed)  # that link was for the old address

    def test_mails_are_limited_and_may_fail(self):
        User.objects.update(confirmed=False)
        for _ in range(7):
            self.client.post("/confirm")
        self.assertEqual(len(mail.outbox), 5)
        Attempt.objects.all().delete()
        with mock.patch("portal.accounts.send_mail", side_effect=ConnectionRefusedError):
            self.assertContains(self.client.post("/confirm", follow=True), "could not be sent")

    @override_settings(PRACTICE=False)
    def test_a_real_website_never_shows_the_link(self):
        User.objects.update(confirmed=False)
        self.assertNotContains(self.client.get("/confirm"), "/confirm/")

    def test_weak_password_and_double_account(self):
        browser = self.client_class()
        for email, password in (("x@example.com", "short"), ("x@example.com", "password1234"), ("ONE@example.com", PASSWORD)):
            self.assertEqual(browser.post("/signup", {"email": email, "password": password}).status_code, 200)
        self.assertEqual(User.objects.count(), 1)

    def test_guessing_is_slowed_down(self):
        browser = self.client_class()
        for _ in range(10):
            self.assertEqual(browser.post("/login", {"username": "one@example.com", "password": "wrong"}).status_code, 200)
        self.assertEqual(browser.post("/login", {"username": "one@example.com", "password": PASSWORD}).status_code, 429)
        Attempt.objects.update(at=timezone.now() - timedelta(minutes=16))
        self.assertRedirects(browser.post("/login", {"username": "one@example.com", "password": PASSWORD}), "/servers")

    def test_sign_in_never_leads_elsewhere(self):
        reply = self.client_class().post("/login?next=https://evil.example/", {"username": "one@example.com", "password": PASSWORD, "next": "https://evil.example/"})
        self.assertEqual(reply.url, "/servers")

    def test_forgotten_password(self):
        browser = self.client_class()
        User.objects.update(confirmed=False)
        for email in ("one@example.com", "nobody@example.com"):
            self.assertRedirects(browser.post("/forgot", {"email": email}), "/forgot/sent")  # the same answer, so nobody learns who has an account
        self.assertEqual(len(mail.outbox), 1)
        link = next(w for w in mail.outbox[0].body.split() if "/forgot/" in w)
        page = browser.get("/" + link.split("/", 3)[3], follow=True)
        browser.post(page.redirect_chain[-1][0], {"new_password1": "another long sentence", "new_password2": "another long sentence"})
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password("another long sentence"))
        self.assertTrue(self.user.confirmed)  # they could read the mail
        self.assertIn("used before", browser.get("/" + link.split("/", 3)[3], follow=True).content.decode())

    def test_every_page_opens(self):
        self.plan(plan="team")
        s = self.server(state={"guards": {"web logs": "active", "ssh": "stopped"}, "exposed": [3306], "blocks": [{"address": "203.0.113.7", "until": 4e9, "why": "x"}]})
        for path in ("/", "/plans", "/account", "/account/password", "/servers", "/servers/add", f"/servers/{s.pk}", f"/servers/{s.pk}/live", f"/servers/{s.pk}/remove", "/plans/solo/practice"):
            reply = self.client.get(path)
            self.assertEqual(reply.status_code, 200, path)
            self.assertNotRegex(reply.content.decode(), r'\sstyle="|<script>|\son\w+="', path)  # the rules sent with each page forbid these
            self.assertIn("script-src 'self'", reply["Content-Security-Policy"])
        for path in ("/", "/signup", "/login", "/forgot", "/forgot/sent", "/plans"):
            self.assertEqual(self.client_class().get(path).status_code, 200, path)
        for path in ("/account", "/servers", "/servers/add", f"/servers/{s.pk}", f"/servers/{s.pk}/live"):
            self.assertEqual(self.client_class().get(path).status_code, 302, path)

    @override_settings(PRACTICE=False)
    def test_practice_doors_are_gone_on_a_real_website(self):
        self.assertEqual(self.client_class().post("/practice-client").status_code, 404)
        self.assertEqual(self.client.post("/plans/solo/practice").status_code, 404)
        self.assertEqual(self.client.post("/billing/cancel-practice").status_code, 404)
        self.client.post("/plans/solo/choose")
        self.assertFalse(Subscription.objects.exists())


class TwoSteps(Base):
    def turn_on(self):
        """Through the page, as a client would. Returns the backup codes."""
        self.client.get("/account/two-step")
        seed = self.client.session["new_seed"]
        page = self.client.post("/account/two-step", {"code": twostep.example(seed), "password": PASSWORD}).content.decode()
        self.user.refresh_from_db()
        self.assertEqual(self.user.two_step_seed, seed)
        return re.findall(r"\b\d{5}-\d{5}\b", page)

    def code(self):
        """The next code the app will show that was not used yet."""
        self.user.refresh_from_db()
        return twostep.example(self.user.two_step_seed, self.user.two_step_last)

    def password(self, browser=None, **more):
        browser = browser or self.client_class()
        return browser, browser.post("/login", {"username": "one@example.com", "password": PASSWORD, **more})

    def is_in(self, browser):
        return browser.get("/account").status_code == 200

    def test_the_codes_are_the_ones_every_app_makes(self):
        key = base64.b32encode(b"12345678901234567890").decode()  # the examples in RFC 6238
        for at, code in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")):
            with mock.patch.object(twostep.time, "time", return_value=at):
                self.assertEqual(twostep.matches(key, code), at // 30)
            with mock.patch.object(twostep.time, "time", return_value=at + 90):
                self.assertIsNone(twostep.matches(key, code))

    def test_turning_on(self):
        other = self.client_class()
        other.force_login(self.user)
        page = self.client.get("/account/two-step")
        self.assertContains(page, "data:image/svg+xml")
        seed = self.client.session["new_seed"]
        for given in ({"code": "000000", "password": PASSWORD}, {"code": twostep.example(seed), "password": "wrong"}, {"code": twostep.example(seed)}):
            self.client.post("/account/two-step", given)
            self.user.refresh_from_db()
            self.assertIsNone(self.user.two_step_since)
        codes = self.turn_on()
        self.assertEqual(len(set(codes)), 10)
        self.assertTrue(self.is_in(self.client))
        self.assertFalse(self.is_in(other))  # every other device is signed out
        self.assertEqual(mail.outbox[-1].subject, "Two-step login is on")

    def test_the_password_alone_opens_nothing(self):
        self.turn_on()
        browser, reply = self.password()
        self.assertRedirects(reply, "/login/code")
        for path in ("/account", "/servers", "/account/two-step", "/account/password"):
            self.assertEqual(browser.get(path).status_code, 302, path)
        self.assertNotIn("_auth_user_id", browser.session)
        self.assertRedirects(browser.post("/login/code", {"code": self.code()}), "/servers")
        self.assertTrue(self.is_in(browser))
        self.assertRedirects(self.client_class().get("/login/code"), "/login")
        stolen = self.client_class()
        stolen.force_login(self.user)  # signed in by any other way, without the second step
        self.assertFalse(self.is_in(stolen))

    def test_a_code_works_once(self):
        self.turn_on()
        code = self.code()
        first, second = self.password()[0], self.password()[0]
        first.post("/login/code", {"code": code})
        second.post("/login/code", {"code": code})
        self.assertEqual((self.is_in(first), self.is_in(second)), (True, False))

    def test_backup_codes(self):
        codes = self.turn_on()
        for given, works in ((codes[0], True), (codes[0], False), (codes[1].replace("-", ""), True), ("00000-00000", False)):
            browser = self.password()[0]
            browser.post("/login/code", {"code": given})
            self.assertEqual(self.is_in(browser), works, given)
        self.assertEqual(self.user.backup_codes.count(), 8)
        fresh = re.findall(r"\b\d{5}-\d{5}\b", self.client.post("/account/two-step", {"do": "codes", "code": self.code()}).content.decode())
        self.assertEqual((len(fresh), self.user.backup_codes.count()), (10, 10))
        browser = self.password()[0]
        browser.post("/login/code", {"code": codes[2]})
        self.assertFalse(self.is_in(browser))  # the old ones are gone

    def test_guessing_codes(self):
        self.turn_on()
        mail.outbox.clear()
        browser = self.password()[0]
        for _ in range(5):
            browser.post("/login/code", {"code": "000000"})
        self.assertContains(browser.post("/login/code", {"code": self.code()}), "Too many wrong codes")
        self.assertFalse(self.is_in(browser))
        self.assertEqual([m.subject for m in mail.outbox], ["Someone has your Guardian password"])
        Attempt.objects.update(at=timezone.now() - timedelta(minutes=16))
        browser.post("/login/code", {"code": self.code()})
        self.assertTrue(self.is_in(browser))
        Attempt.objects.bulk_create(Attempt(key=f"code:{self.user.pk}", at=timezone.now() - timedelta(hours=2)) for _ in range(20))
        self.assertIn("Too many", twostep.check(self.user, self.code()))  # slowly, all day long, does not work either

    def test_waiting_too_long_or_a_new_password(self):
        self.turn_on()
        browser = self.password()[0]
        half = browser.session
        half["half"] = {**half["half"], "at": time.time() - 601}
        half.save()
        self.assertRedirects(browser.post("/login/code", {"code": self.code()}), "/login")
        browser = self.password()[0]
        self.user.set_password("another long sentence")
        self.user.save()
        self.assertRedirects(browser.post("/login/code", {"code": self.code()}), "/login")

    def test_it_ends_where_you_wanted_to_go_but_never_elsewhere(self):
        self.turn_on()
        for wanted, end in (("/account", "/account"), ("https://evil.example/", "/servers")):
            browser = self.password(next=wanted)[0]
            self.assertRedirects(browser.post("/login/code", {"code": self.code()}), end)
            User.objects.update(two_step_last=0)

    def test_a_forgotten_password_does_not_switch_it_off(self):
        self.turn_on()
        browser = self.client_class()
        browser.post("/forgot", {"email": "one@example.com"})
        link = next(w for w in mail.outbox[-1].body.split() if "/forgot/" in w)
        page = browser.get("/" + link.split("/", 3)[3], follow=True)
        browser.post(page.redirect_chain[-1][0], {"new_password1": PASSWORD, "new_password2": PASSWORD})
        self.assertFalse(self.is_in(browser))
        self.assertRedirects(self.password(browser)[1], "/login/code")

    def test_turning_off_takes_a_code(self):
        self.turn_on()
        self.client.post("/account/two-step", {"do": "off", "code": "000000"})
        self.user.refresh_from_db()
        self.assertTrue(self.user.two_step_since)
        self.assertRedirects(self.client.post("/account/two-step", {"do": "off", "code": self.code()}), "/account")
        self.assertFalse(BackupCode.objects.exists())
        self.assertRedirects(self.password()[1], "/servers")
        self.assertEqual(mail.outbox[-1].subject, "Two-step login is off")

    def test_a_stolen_database_makes_no_codes(self):
        codes = self.turn_on()
        stored = json.dumps([list(User.objects.values()), list(BackupCode.objects.values()), self.client.session.items().__repr__()], default=str)
        self.assertNotIn(twostep.secret(self.user.two_step_seed), stored)
        self.assertFalse([c for c in codes if c in stored or c.replace("-", "") in stored])
        with override_settings(SECRET_KEY="someone else's"):
            self.assertIsNone(twostep.matches(twostep.secret(self.user.two_step_seed), "x"))
            other = twostep.secret(self.user.two_step_seed)
        self.assertNotEqual(other, twostep.secret(self.user.two_step_seed))

    def test_help_for_a_lost_phone(self):
        with self.assertRaises(CommandError):
            call_command("two_step_off", "one@example.com")
        self.turn_on()
        call_command("two_step_off", "One@example.com", stdout=io.StringIO())
        self.assertRedirects(self.password()[1], "/servers")
        self.assertIn("We turned off", mail.outbox[-1].body)

    def test_an_unchecked_address_cannot_use_it(self):
        User.objects.update(confirmed=False)  # else someone could lock the real owner of an address out of it
        self.assertRedirects(self.client.get("/account/two-step"), "/confirm")

    def test_codes_are_only_filled_in_for_the_practice_client(self):
        self.client.get("/account/two-step")
        self.assertNotContains(self.client.get("/account/two-step"), 'value="' + twostep.example(self.client.session["new_seed"]))
        browser = self.client_class()
        browser.post("/practice-client")
        page = browser.get("/account/two-step")
        self.assertContains(page, "filled in for you")
        with override_settings(PRACTICE=False):
            self.assertNotContains(browser.get("/account/two-step"), "filled in for you")
        browser.post("/account/two-step", {"code": twostep.example(browser.session["new_seed"])})
        self.assertTrue(self.is_in(browser))
        again = self.client_class()
        again.post("/practice-client")
        self.assertTrue(self.is_in(again))


class Payment(Base):
    KEYS = {"STRIPE_SECRET_KEY": "test", "STRIPE_WEBHOOK_SECRET": "secret"}

    def tell(self, kind, thing, secret="secret"):
        body = json.dumps({"id": "evt_1", "object": "event", "type": kind, "data": {"object": thing}})
        now = int(time.time())
        sign = hmac.new(secret.encode(), f"{now}.{body}".encode(), hashlib.sha256).hexdigest()
        return self.client_class().post("/stripe/webhook", body, content_type="application/json", headers={"Stripe-Signature": f"t={now},v1={sign}"})

    def stripe(self, **subscription):
        found = {"id": "sub_1", "status": "active", "customer": "cus_1", "metadata": {"user": str(self.user.pk), "plan": "solo"},
                 "items": {"data": [{"current_period_end": 1_900_000_000, "price": {"unit_amount": 1900}}]}, **subscription}
        fake = mock.Mock()
        fake.v1.subscriptions.retrieve.return_value.to_dict.return_value = found
        fake.v1.checkout.sessions.create.return_value.url = "https://checkout.stripe.com/x"
        fake.v1.billing_portal.sessions.create.return_value.url = "https://billing.stripe.com/x"
        fake.construct_event = billing.stripe.StripeClient("test").construct_event  # the real check
        return mock.patch.object(billing, "client", return_value=fake)

    def test_practice_plan(self):
        self.assertRedirects(self.client.post("/plans/team/choose"), "/plans/team/practice")
        self.client.post("/plans/team/practice")
        self.assertEqual((self.user.server_limit, self.user.subscription.practice), (5, True))
        self.client.post("/billing/cancel-practice")
        self.assertEqual(self.user.server_limit, 0)

    def test_stripe_decides_when_a_plan_starts(self):
        with override_settings(**self.KEYS), self.stripe() as client:
            self.assertEqual(self.client.post("/plans/solo/choose").url, "https://checkout.stripe.com/x")
            order = client().v1.checkout.sessions.create.call_args.kwargs["params"]
            self.assertEqual(order["line_items"][0]["price_data"]["unit_amount"], 1900)
            self.client.get("/billing/done")
            self.assertEqual(self.user.server_limit, 0)  # opening the thank-you page buys nothing
            self.assertEqual(self.client.post("/plans/solo/practice").status_code, 404)
            self.assertEqual(self.tell("checkout.session.completed", {"id": "cs_1", "object": "checkout.session", "subscription": "sub_1"}).status_code, 204)
            self.assertEqual(self.user.server_limit, 1)
            self.assertEqual(self.client.post("/plans/team/choose").url, "/billing")
            self.assertEqual(self.client.get("/billing").url, "https://billing.stripe.com/x")

    def test_changed_and_ended_plans(self):
        with override_settings(**self.KEYS):
            thing = {"id": "sub_1", "object": "subscription"}
            for changes, limit in (({"items": {"data": [{"price": {"unit_amount": 7900}}]}}, 5), ({"status": "past_due"}, 1), ({"status": "unpaid"}, 0), ({}, 1), ({"status": "canceled"}, 0)):
                with self.stripe(**changes):
                    self.assertEqual(self.tell("customer.subscription.updated", thing).status_code, 204)
                self.assertEqual(self.user.server_limit, limit, changes)

    def test_false_messages_change_nothing(self):
        thing = {"id": "sub_1", "object": "subscription"}
        self.assertEqual(self.tell("customer.subscription.updated", thing).status_code, 404)  # payments not set up
        with override_settings(**self.KEYS), self.stripe() as client:
            self.assertEqual(self.tell("customer.subscription.updated", thing, "wrong").status_code, 400)
            self.assertEqual(self.client.post("/stripe/webhook", "{}", content_type="application/json").status_code, 400)
            client().v1.subscriptions.retrieve.assert_not_called()
        self.assertFalse(Subscription.objects.exists())

    def test_a_smaller_plan_needs_fewer_servers(self):
        self.plan(plan="team")
        self.server(), self.server(token="u" * 64)
        self.assertRedirects(self.client.post("/plans/solo/choose"), "/plans")
        self.client.post("/plans/solo/practice")
        self.assertEqual(self.user.subscription.plan, "team")


class Connecting(Base):
    def test_one_code_one_server(self):
        self.plan()
        page = self.client.post("/servers/add", {"name": "Shop", "may_act": "on"}).content.decode()
        code = JoinCode.objects.get()
        secret = page.split("bash -s -- ")[1].split(" ")[0]
        self.assertEqual(code.code, fingerprint(secret))
        self.assertEqual(self.client.get(f"/servers/joined/{code.pk}").json(), {"at": None, "expired": False})
        self.assertEqual(self.call("join", {"code": secret, "token": "short"}).status_code, 400)
        reply = self.call("join", {"code": secret, "token": TOKEN, "host": "web1", "version": "4.2.0", "may_act": True})
        self.assertEqual(reply.json(), {"name": "Shop"})
        self.assertNotIn(TOKEN, str(Server.objects.values()))
        self.assertEqual(self.client.get(f"/servers/joined/{code.pk}").json()["at"], f"/servers/{Server.objects.get().pk}")
        self.assertEqual(self.call("join", {"code": secret, "token": "u" * 64}).status_code, 403)
        self.assertEqual(Server.objects.count(), 1)

    def test_no_plan_no_room_and_old_codes(self):
        self.assertRedirects(self.client.post("/servers/add", {"name": "Shop"}), "/plans")
        secret, code = JoinCode.make(self.user, "Shop", False)
        self.assertEqual(self.call("join", {"code": secret, "token": TOKEN}).status_code, 402)
        self.plan()
        JoinCode.objects.update(expires=timezone.now() - timedelta(seconds=1))
        self.assertEqual(self.call("join", {"code": secret, "token": TOKEN}).status_code, 403)
        self.server()
        self.assertRedirects(self.client.get("/servers/add"), "/plans")

    def test_guessing_codes_is_slowed_down(self):
        for _ in range(20):
            self.assertEqual(self.call("join", {"code": "x" * 32, "token": TOKEN}).status_code, 403)
        self.assertEqual(self.call("join", {"code": "x" * 32, "token": TOKEN}).status_code, 429)

    def test_report(self):
        self.plan()
        s = self.server(seen=None)
        report = {"host": "web1", "version": "4.2.0", "may_act": False, "auto_block": True, "attacks": 7, "blocked": 1, "guards": {"ssh": "active"},
                  "blocks": [{"address": "203.0.113.7", "until": 4e9, "why": "guessing"}, {"address": "nonsense"}],
                  "incidents": [{"number": 3, "title": "SQL injection", "severity": "high", "address": "203.0.113.7", "count": 7, "first": 1, "last": time.time(), "blocked": True}]}
        self.assertEqual(self.call("sync", report, TOKEN).json(), {"wait": 30, "commands": []})
        report["incidents"][0]["count"] = 9
        self.call("sync", report, TOKEN)
        self.assertEqual([i.count for i in Incident.objects.all()], [9])
        page = self.client.get(f"/servers/{s.pk}").content.decode()
        self.assertIn("SQL injection", page)
        self.assertNotIn("Lock down server", page)  # this server only lets the website look
        self.assertEqual(self.call("sync", report, TOKEN).json()["wait"], 5)  # somebody is looking now

    def test_a_server_in_the_wrong_hands(self):
        self.plan()
        s = self.server()
        nasty = "<script>alert(1)</script>"
        for body in ({"host": nasty, "guards": {nasty: nasty}, "blocks": [{"address": "1.2.3.4", "why": nasty}],
                      "incidents": [{"number": 1, "title": nasty * 99, "severity": "high", "summary": nasty, "got_in": nasty, "first": -5, "last": 1e300}]},
                     {"host": 5, "guards": [1], "blocks": {"a": 1}, "incidents": "x", "attacks": "many", "lockdown_until": float("inf"), "exposed": ["x", None, 99999999], "done": [1, {"id": "x"}]},
                     {"incidents": [None, {"severity": "high"}, {"number": 2, "severity": "wild"}, {"number": 2**80, "severity": "low"}], "blocks": [{"address": "1.2.3.4", "until": 1e300}]}):
            self.assertEqual(self.call("sync", body, TOKEN).status_code, 200, body)
            for path in ("/servers", f"/servers/{s.pk}"):
                self.assertNotIn(nasty, self.client.get(path).content.decode())
        for body in ("[]", "nonsense", "x" * 500_000):
            reply = self.client_class().post("/api/v1/sync", body, content_type="application/json", headers={"Authorization": f"Bearer {TOKEN}"})
            self.assertEqual(reply.status_code, 400)

    def test_a_server_only_reaches_its_own(self):
        other = User.objects.create_user("two@example.com", PASSWORD)
        self.plan(), self.plan(other)
        mine, theirs = self.server(), self.server(other, "u" * 64)
        order = Command.objects.create(server=theirs, what="lockdown")
        self.assertEqual(self.call("sync", {"may_act": True, "done": [{"id": order.pk, "worked": True, "result": "x"}]}, TOKEN).json()["commands"], [])
        order.refresh_from_db()
        self.assertIsNone(order.finished)
        for path in ("", "/live", "/remove"):
            self.assertEqual(self.client.get(f"/servers/{theirs.pk}{path}").status_code, 404)
        self.assertEqual(self.client.post(f"/servers/{theirs.pk}/do", {"what": "lockdown"}).status_code, 404)
        self.assertEqual(self.client.post(f"/servers/{theirs.pk}/remove").status_code, 404)
        self.assertEqual(self.call("sync", {}, "wrong" * 10).status_code, 401)
        self.assertEqual(self.call("sync", {}).status_code, 401)
        self.assertTrue(mine.live)

    def test_buttons(self):
        self.plan()
        s = self.server()
        at = f"/servers/{s.pk}/do"
        for given in ({"what": "block", "address": "nonsense"}, {"what": "block", "address": "10.0.0.0/8"}, {"what": "block", "address": "0.0.0.0/0"}, {"what": "block"}):
            self.client.post(at, given)
        self.assertEqual(self.client.post(at, {"what": "reboot"}).status_code, 404)
        self.assertEqual(self.client.get(at).status_code, 405)
        self.assertFalse(Command.objects.exists())
        self.client.post(at, {"what": "block", "address": "203.0.113.7"})
        order = self.call("sync", {"may_act": True}, TOKEN).json()["commands"]
        self.assertEqual(order, [{"id": Command.objects.get().pk, "do": "block", "address": "203.0.113.7"}])
        self.call("sync", {"may_act": True, "done": [{"id": order[0]["id"], "worked": True, "result": "It is blocked."}]}, TOKEN)
        self.assertIn("It is blocked.", self.client.get(f"/servers/{s.pk}").content.decode())
        self.assertEqual(self.call("sync", {"may_act": True}, TOKEN).json()["commands"], [])

    def test_requests_do_not_arrive_late_or_unwanted(self):
        self.plan()
        s = self.server()
        Command.objects.create(server=s, what="lockdown", created=timezone.now() - timedelta(minutes=11))
        self.assertEqual(self.call("sync", {"may_act": True}, TOKEN).json()["commands"], [])
        Command.objects.create(server=s, what="lockdown")
        self.assertEqual(self.call("sync", {"may_act": False}, TOKEN).json()["commands"], [])
        Command.objects.all().delete()
        for change in ({"may_act": False}, {"may_act": True, "seen": timezone.now() - timedelta(minutes=5)}):
            Server.objects.update(**change)
            self.client.post(f"/servers/{s.pk}/do", {"what": "lockdown"})
        self.assertFalse(Command.objects.exists())

    def test_ended_plan_and_leaving(self):
        s = self.server()
        self.assertEqual(self.call("sync", {}, TOKEN).status_code, 402)
        self.assertIn("still protects itself", self.client.get(f"/servers/{s.pk}").content.decode())
        self.assertEqual(self.call("leave", {}, "u" * 64).status_code, 401)
        self.assertEqual(self.call("leave", {}, TOKEN).status_code, 200)
        self.assertFalse(Server.objects.exists())

    def test_what_a_server_downloads(self):
        script = self.client.get("/connect.sh").content.decode()
        self.assertTrue(script.startswith("#!/usr/bin/env bash\n") and script.endswith('main "$@"\n') and "\r" not in script)
        with tarfile.open(fileobj=io.BytesIO(b"".join(self.client.get("/download/guardian.tar.gz").streaming_content))) as tar:
            names = tar.getnames()
        self.assertIn("guardian-agent/install.sh", names)
        self.assertIn("guardian-agent/guardian/link.py", names)
        self.assertFalse([n for n in names if "website" in n or ".git" in n or "secrets" in n or n.endswith((".db", ".sqlite3", ".pyc"))])
