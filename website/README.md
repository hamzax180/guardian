# The Guardian website

Homepage, accounts, plans, and the pages where clients see their servers. Built with Django.

## Try it on your own computer

You need Python 3.10 or newer. In this folder:

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
export SITE_PRACTICE=1 SITE_DEBUG=1                 # PowerShell: $env:SITE_PRACTICE = "1"; $env:SITE_DEBUG = "1"
python manage.py migrate
python manage.py runserver
```

Open http://127.0.0.1:8000. Practice mode takes no money, prints mails in the window, and has a button that signs you in
as a practice client. It must never be on for a real website.

Tests: `SITE_PRACTICE=1 python manage.py test`

## How a client's server connects

1. The client clicks Add a server and gets one line to paste. The code in it works once, for one hour.
2. The line installs Guardian. The server makes its own key and sends it with the code to `/api/v1/join`. This website keeps
   only a fingerprint of the key, so a stolen database opens nothing.
3. From then on the server calls `/api/v1/sync` every 30 seconds, or every 5 while its owner is looking. It brings news and
   takes along what the owner asked for.

This website never calls a server and has no way to log in to one. It can ask for four things: block, unblock, lock down,
end a lockdown. Each server decides for itself whether it accepts them, and a request older than 10 minutes is dropped.

| File | What it does |
|---|---|
| `portal/plans.py` | Names, prices and number of servers of each plan |
| `portal/views.py` | The pages, and what the homepage claims |
| `portal/billing.py` | Plans and Stripe |
| `portal/link.py` | What the servers of clients call and download |
| `portal/guard.py` | Slows down guessing of passwords and codes |
| `../guardian/link.py` | The other end, on the client's server |

## Going live

You need a server, a domain name, and a Stripe account.

**1. Settings.** Set these as environment variables, in a file only the website's own user can read. Leave out `SITE_PRACTICE`.

| Name | Value |
|---|---|
| `SITE_SECRET_KEY` | A long random text: `python -c "import secrets; print(secrets.token_urlsafe(64))"` |
| `SITE_URL` | `https://your-domain` |
| `SITE_DATA` | A folder for the database, outside this one. Back it up. |
| `SITE_BEHIND_PROXY` | `1` when nginx or Caddy stands in front, as below |
| `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET` | From your Stripe account, see step 3 |
| `SITE_CURRENCY`, `SITE_CURRENCY_SIGN` | For example `eur` and `€`. Without them: `usd` and `$` |
| `MAIL_HOST`, `MAIL_PORT`, `MAIL_USER`, `MAIL_PASSWORD`, `MAIL_FROM` | Your mail service, for forgotten passwords |

**2. Start it.**

```bash
python manage.py migrate && python manage.py collectstatic --noinput
gunicorn config.wsgi --bind 127.0.0.1:8000 --workers 3
```

Put nginx or Caddy in front for the encryption. It has to add the visitor's address to `X-Forwarded-For` and set
`X-Forwarded-Proto`. Caddy does both by itself: `your-domain { reverse_proxy 127.0.0.1:8000 }`

**3. Stripe.** Card details never reach this website; Stripe's own pages ask for them.

- Under Webhooks, add `https://your-domain/stripe/webhook` with the events `checkout.session.completed`,
  `customer.subscription.created`, `customer.subscription.updated` and `customer.subscription.deleted`. Its signing secret is
  `STRIPE_WEBHOOK_SECRET`.
- In the settings of the customer portal, allow cancelling and changing the card.
- In the Checkout settings, limit customers to one subscription, so nobody pays twice by accident.
- Use Stripe's test keys first and buy a plan with one of its test cards. Then switch to the live keys.

**4. A new version of Guardian for clients:** delete `guardian.tar.gz` in `SITE_DATA`. The next download makes a fresh one from
the folder above this one.

## Still missing before you sell it

- Two-step login. A client's account can lock down their servers, so a password alone is thin.
- Checking that a new account's email address is real.
- Terms, a privacy page, and an agreement about handling client data. Attackers' addresses count as personal data in the EU.
- Alerts from this website when a server goes silent. Today the page shows it, but nobody is told.
- A signature on the download, so that a break-in at this website cannot send clients a changed Guardian.
