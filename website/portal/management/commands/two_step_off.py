from django.core.management.base import BaseCommand, CommandError

from portal import twostep
from portal.accounts import tell
from portal.models import User


class Command(BaseCommand):
    help = "Turns off two-step login for a client who lost both the phone and the backup codes. First make sure it is really them."

    def add_arguments(self, parser):
        parser.add_argument("email")

    def handle(self, *args, email, **options):
        user = User.objects.filter(email=email.lower()).first()
        if not user:
            raise CommandError("There is no account with this email.")
        if not user.two_step_since:
            raise CommandError("This account does not use two-step login.")
        twostep.turn_off(user)
        tell(user, "Two-step login is off", "We turned off two-step login for your Guardian account, because you asked us to.\n\n"
                                            "Was it not you? Change your password now and answer this mail.\n")
        self.stdout.write("Two-step login is off for this account, and its owner got a mail.")
