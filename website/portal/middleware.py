from django.contrib.auth import logout


class SecondStep:
    """Someone who uses two-step login is only signed in after both steps, no matter which page signed them in.
    This also signs out every other device at the moment it is turned on."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = request.user
        if user.is_authenticated and user.two_step_since and request.session.get("two_step") != user.two_step_seed:
            logout(request)
        return self.get_response(request)


class PageRules:
    """Rules the browser enforces on every page: nothing from other places is loaded, and no other site can show ours in a frame."""
    POLICY = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; "
              "base-uri 'none'; form-action 'self' https://checkout.stripe.com https://billing.stripe.com; frame-ancestors 'none'")

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.headers.setdefault("Content-Security-Policy", self.POLICY)
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
        if request.user.is_authenticated:  # so that "back" after signing out shows nothing
            response.headers.setdefault("Cache-Control", "no-store")
        return response
