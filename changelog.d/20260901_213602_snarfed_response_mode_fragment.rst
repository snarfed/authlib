Added
~~~~~

- Honor the ``response_mode`` request parameter in ``AuthorizationCodeGrant``,
  so that browser based clients can ask for the authorization code in the URL
  fragment instead of the query string. It defaults to ``query``, as before,
  and can be changed with ``DEFAULT_RESPONSE_MODE``.
  ``create_response_mode_response()`` moved from ``authlib.oidc.core.grants.util``
  to ``authlib.oauth2.rfc6749.util``.
- The RFC 9207 ``iss`` parameter is returned in the same place as the rest of
  the authorization response, instead of always in the query string.
- Authorization endpoint error responses follow the requested ``response_mode``
  too, so a client asking for ``fragment`` sees errors as well as codes.
  ``DEFAULT_RESPONSE_MODE`` and the new ``response_mode`` property are on
  ``AuthorizationEndpointMixin``.
