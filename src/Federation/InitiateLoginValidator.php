<?php

declare(strict_types=1);

namespace SimpleSAML\Module\authoauth2\Federation;

use SimpleSAML\Error\BadRequest;

/**
 * Validates a third party login initiation request (OpenID Connect Core 1.0 §4)
 * and turns it into the intent the controller acts on.
 *
 * The spec defines exactly three parameters, and everything else "MUST be
 * ignored by the Client":
 *   iss              REQUIRED. Issuer Identifier for the OP that the RP is to
 *                    send the Authentication Request to; must be an https URL.
 *   login_hint       OPTIONAL. Hint to the OP about the End-User; "the meaning
 *                    of this string-valued parameter is left to the OP's
 *                    discretion", so we never interpret it.
 *   target_link_uri  OPTIONAL. Where to go afterwards; "RPs MUST verify the
 *                    value ... to prevent being used as an open redirector".
 *
 * The security property that matters here is that an unauthenticated third
 * party cannot choose which OP we talk to, nor where the user lands afterwards.
 * Both are answered from configuration only: `iss` must name an OP that an
 * authoauth2 auth source is configured for, and `target_link_uri` must pass the
 * configured allowlist.
 */
class InitiateLoginValidator
{
    /**
     * login_hint is opaque to us and travels in a redirect or a signed request
     * object, so an upper bound keeps a hostile initiator from inflating either.
     */
    public const MAX_LOGIN_HINT_LENGTH = 255;

    private readonly RedirectTargetAllowlist $allowedTargets;

    /**
     * @param array<string, string> $authSourcesByOpEntityId OP entity ID => auth source id,
     *                                                       built from authsources.php by the caller
     * @param mixed $allowedTargetPrefixes https URL prefixes accepted as target_link_uri
     */
    public function __construct(
        private readonly array $authSourcesByOpEntityId,
        mixed $allowedTargetPrefixes,
    ) {
        $this->allowedTargets = new RedirectTargetAllowlist($allowedTargetPrefixes);
    }

    /**
     * @param array<array-key, mixed> $params raw request parameters, from query or form body
     * @return array{authSourceId: string, loginHint: string|null, targetLinkUri: string|null}
     * @throws BadRequest when a parameter is missing, malformed, or not permitted
     */
    public function validate(array $params): array
    {
        $issuer = self::requireSingleValue($params, 'iss');
        if ($issuer === null || $issuer === '') {
            throw new BadRequest('The iss parameter is required to initiate a login.');
        }
        self::assertHttpsUrl($issuer, 'iss');

        $authSourceId = $this->authSourcesByOpEntityId[$issuer] ?? null;
        if ($authSourceId === null) {
            throw new BadRequest(
                'This installation is not configured to authenticate at the OpenID Provider ' . $issuer . '.',
            );
        }

        $loginHint = self::requireSingleValue($params, 'login_hint');
        if ($loginHint !== null) {
            $loginHint = trim($loginHint);
            if ($loginHint === '') {
                $loginHint = null;
            } elseif (strlen($loginHint) > self::MAX_LOGIN_HINT_LENGTH) {
                throw new BadRequest('The login_hint parameter is too long.');
            }
        }

        $targetLinkUri = self::requireSingleValue($params, 'target_link_uri');
        if ($targetLinkUri !== null) {
            if ($this->allowedTargets->isEmpty()) {
                throw new BadRequest(
                    'target_link_uri cannot be honoured because no allowed targets are configured'
                    . ' in federation.initiateLogin.allowedTargets.',
                );
            }
            if (!$this->allowedTargets->accepts($targetLinkUri)) {
                throw new BadRequest('The target_link_uri is not an allowed target for this installation.');
            }
        }

        return [
            'authSourceId' => $authSourceId,
            'loginHint' => $loginHint,
            'targetLinkUri' => $targetLinkUri,
        ];
    }

    /**
     * A parameter must appear at most once and must be a scalar string: repeated
     * parameters would otherwise let a caller pick which of two conflicting
     * values a downstream consumer happens to see first.
     *
     * @param array<array-key, mixed> $params
     */
    private static function requireSingleValue(array $params, string $name): ?string
    {
        if (!array_key_exists($name, $params)) {
            return null;
        }
        $value = $params[$name];
        if (!is_string($value)) {
            throw new BadRequest('The ' . $name . ' parameter must be given exactly once.');
        }
        return $value;
    }

    /**
     * "Its value MUST be a URL using the https scheme" (§4, on iss), and an
     * Issuer Identifier carries no query, fragment or credentials. Nothing that
     * looks otherwise can be a valid issuer, so there is nothing to normalise —
     * refuse it instead of trying to repair it.
     */
    private static function assertHttpsUrl(string $url, string $parameterName): void
    {
        $parts = parse_url($url);
        if (
            $parts === false
            || ($parts['scheme'] ?? '') !== 'https'
            || ($parts['host'] ?? '') === ''
            || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['query']) || isset($parts['fragment'])
        ) {
            throw new BadRequest('The ' . $parameterName . ' parameter must be an https URL.');
        }
    }
}
