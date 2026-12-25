from django import forms
from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError

from .models import User


class SignUp(forms.Form):
    email = forms.EmailField(label="Email", max_length=254, widget=forms.EmailInput(attrs={"autocomplete": "email", "autofocus": True}))
    password = forms.CharField(label="Password", max_length=200, strip=False, help_text="At least 12 characters. A sentence works well.",
                               widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}))

    def clean_email(self):
        email = self.cleaned_data["email"].lower()
        if User.objects.filter(email=email).exists():
            raise ValidationError("There is already an account with this email. Sign in instead.")
        return email

    def clean(self):
        given = super().clean()
        if given.get("password"):
            try:
                validate_password(given["password"], User(email=given.get("email", "")))
            except ValidationError as exc:
                self.add_error("password", exc)
        return given


class SignInForm(AuthenticationForm):
    error_messages = {"invalid_login": "This email and password do not belong together.", "inactive": "This account is closed."}


class Code(forms.Form):
    code = forms.CharField(label="Code", max_length=30, widget=forms.TextInput(attrs={"autocomplete": "one-time-code", "inputmode": "numeric", "autofocus": True}))


class TwoStepOn(Code):
    password = forms.CharField(label="Your password", max_length=200, strip=False, widget=forms.PasswordInput(attrs={"autocomplete": "current-password"}))


class AddServer(forms.Form):
    name = forms.CharField(label="What do you call this server?", max_length=60, help_text="Only you see this. For example: Webshop.",
                           widget=forms.TextInput(attrs={"autofocus": True, "autocomplete": "off"}))
    may_act = forms.BooleanField(label="Let me block, unblock and lock down from this website", required=False,
                                 help_text="Without this, the website can only look. You can change it later on the server itself.")
