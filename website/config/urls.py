from django.contrib.auth import views as auth
from django.urls import path, reverse_lazy

from portal import accounts, billing, link, views

FORM = "portal/form.html"
urlpatterns = [
    path("", views.home, name="home"),
    path("signup", accounts.signup, name="signup"),
    path("confirm", accounts.confirm, name="confirm"),
    path("confirm/<str:token>", accounts.confirm_link, name="confirm_link"),
    path("login", accounts.SignIn.as_view(), name="login"),
    path("login/code", accounts.second_step, name="second_step"),
    path("practice-client", accounts.practice_client, name="practice_client"),
    path("logout", auth.LogoutView.as_view(), name="logout"),
    path("account", views.account, name="account"),
    path("account/two-step", accounts.two_step, name="two_step"),
    path("account/password", accounts.NewPassword.as_view(), name="password"),
    path("forgot", auth.PasswordResetView.as_view(
        template_name=FORM, email_template_name="portal/forgot_mail.txt", subject_template_name="portal/forgot_subject.txt",
        success_url=reverse_lazy("forgot_sent"),
        extra_context={"title": "Forgot your password?", "text": "We send you a link that works for one hour.", "button": "Send the link"}), name="forgot"),
    path("forgot/sent", accounts.forgot_sent, name="forgot_sent"),
    path("forgot/<uidb64>/<token>", accounts.ForgottenPassword.as_view(), name="password_reset_confirm"),

    path("plans", views.plans, name="plans"),
    path("plans/<str:plan>/choose", billing.choose, name="choose"),
    path("plans/<str:plan>/practice", billing.practice, name="practice"),
    path("billing", billing.manage, name="billing"),
    path("billing/done", billing.done, name="billing_done"),
    path("billing/cancel-practice", billing.cancel_practice, name="cancel_practice"),
    path("stripe/webhook", billing.webhook, name="webhook"),

    path("servers", views.servers, name="servers"),
    path("servers/add", views.add_server, name="add_server"),
    path("servers/joined/<int:number>", views.joined, name="joined"),
    path("servers/<int:number>", views.server, name="server"),
    path("servers/<int:number>/live", views.server_live, name="server_live"),
    path("servers/<int:number>/do", views.do, name="do"),
    path("servers/<int:number>/remove", views.remove, name="remove"),

    # called by the servers of clients
    path("connect.sh", link.script, name="script"),
    path("download/guardian.tar.gz", link.package, name="package"),
    path("api/v1/join", link.join, name="join"),
    path("api/v1/sync", link.sync, name="sync"),
    path("api/v1/leave", link.leave, name="leave"),
]
