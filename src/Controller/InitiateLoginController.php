<?php

declare(strict_types=1);

namespace SimpleSAML\Module\authoauth2\Controller;

use SimpleSAML\Auth\Simple as AuthSimple;
use SimpleSAML\Configuration;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Error\NotFound;
use SimpleSAML\Logger;
use SimpleSAML\Module\authoauth2\Federation\InitiateLoginValidator;
use SimpleSAML\Module\authoauth2\Lib\RequestUtilities;
use SimpleSAML\OpenID\Codebooks\ParamsEnum;
use Symfony\Component\HttpFoundation\Request;

/**
 * The RP's login initiation endpoint, OpenID Connect Core 1.0 §4: an OP or
 * another trusted party redirects the user agent here and asks us to start an
 * authentication request against a specific OP, optionally carrying a hint about
 * which user is expected and where to go afterwards.
 *
 * The endpoint adds no new session mechanics. After validating the request it
 * hands over to SimpleSAMLphp's regular login machinery, so the auth source runs
 * exactly as it does for a login that started on the site: state saving, PKCE,
 * the POST front channel for federation sources, the linkback, attribute
 * processing and finally the redirect to ReturnTo.
 *
 * Configured by the 'initiateLogin' block inside the module's 'federation'
 * config (its mere presence enables the endpoint):
 *   uri               published initiate_login_uri, defaults to this route
 *   allowedTargets    https URL prefixes accepted as target_link_uri
 *   defaultReturnTo   where to send the user when no target_link_uri was given
 */
class InitiateLoginController
{
    private readonly Configuration $config;

    public function __construct(?Configuration $config = null)
    {
        $this->config = $config ?? Configuration::getInstance();
    }

    public function initiate(Request $request): void
    {
        $initiationConfig = $this->initiationConfig();

        $params = RequestUtilities::getRequestParams($request);
        $validator = new InitiateLoginValidator(
            $this->authSourcesByOpEntityId(),
            $initiationConfig['allowedTargets'] ?? [],
        );
        $intent = $validator->validate($params);

        $returnTo = $intent['targetLinkUri'] ?? self::defaultReturnTo($initiationConfig);

        // Never log the hint itself: in practice it is an e-mail address or a
        // username, and this endpoint is reachable by anonymous third parties.
        Logger::info('authoauth2: third party initiated login through auth source '
            . $intent['authSourceId']
            . ($intent['loginHint'] === null ? ' without' : ' with') . ' a login hint');

        $this->sendAntiFramingHeaders();
        $this->startLogin($intent['authSourceId'], $this->loginParameters($returnTo, $intent['loginHint']));
    }

    /**
     * Headers that stop another site from framing this endpoint and silently
     * logging a user in (§4 recommends frame busting against clickjacking).
     * They are set before handing over because the response that follows - a
     * redirect, or SSP's auto-submitting "Sending message" page - is rendered by
     * SimpleSAMLphp rather than by us.
     *
     * @return list<string>
     */
    protected function antiFramingHeaders(): array
    {
        return [
            "Content-Security-Policy: frame-ancestors 'none'",
            'X-Frame-Options: DENY',
        ];
    }

    protected function sendAntiFramingHeaders(): void
    {
        foreach ($this->antiFramingHeaders() as $header) {
            /** @psalm-suppress PrintExpr header() is how we protect a response we do not render. */
            header($header);
        }
    }

    /**
     * Start the login. Visible for testing: SimpleSAMLphp never returns from
     * login(), so a test has to intercept here rather than assert on a response.
     *
     * @param array<string, mixed> $params
     * @throws \Exception when the auth source cannot start a login
     */
    protected function startLogin(string $authSourceId, array $params): void
    {
        (new AuthSimple($authSourceId))->login($params);
    }

    /**
     * The parameters handed to the auth source.
     *
     * @return array<string, mixed>
     */
    protected function loginParameters(string $returnTo, ?string $loginHint): array
    {
        $params = [
            'ReturnTo' => $returnTo,
            // The initiation request is often a POST; without this SSP would fold
            // iss/login_hint/target_link_uri into the ReturnTo URL.
            'KeepPost' => false,
        ];
        if ($loginHint !== null) {
            // State keys prefixed 'oidc:' become authorization request parameters
            // (OpenIDConnect::getAuthorizeOptionsFromState()), on both the GET and
            // the POST front-channel path, and login_hint is carried into the
            // signed Request Object that federation sources deliver.
            $params['oidc:' . ParamsEnum::LoginHint->value] = $loginHint;
        }

        return $params;
    }

    /**
     * @return array<string, mixed> the 'initiateLogin' config block
     * @throws NotFound when initiation is not configured on this instance
     */
    protected function initiationConfig(): array
    {
        $federation = $this->config
            ->getOptionalConfig('authoauth2.php')
            ->getOptionalArray('federation', null);
        $initiation = is_array($federation) ? ($federation['initiateLogin'] ?? null) : null;
        if (!is_array($initiation)) {
            throw new NotFound('This installation does not accept third party initiated logins.');
        }

        return $initiation;
    }

    /**
     * Which OPs an unauthenticated initiator may pick, derived from what the
     * administrator configured rather than from anything on the request.
     *
     * @return array<string, string> OP entity ID => auth source id
     */
    protected function authSourcesByOpEntityId(): array
    {
        try {
            $authSources = Configuration::getConfig('authsources.php')->toArray();
        } catch (\Exception $e) {
            Logger::warning('authoauth2: could not read authsources.php for a login initiation request: '
                . $e->getMessage());
            return [];
        }

        $byOpEntityId = [];
        /** @var array<string, mixed> $authSources */
        foreach ($authSources as $name => $definition) {
            if (!is_array($definition) || !is_string($definition[0] ?? null)) {
                continue;
            }
            // Same type-prefix test the federation status page uses.
            if (!str_starts_with(strtolower((string)$definition[0]), 'authoauth2:')) {
                continue;
            }
            // opEntityId wins over issuer, as it does in the federation provider.
            $opEntityId = self::configuredOpEntityId($definition);
            if ($opEntityId === null) {
                continue;
            }
            if (isset($byOpEntityId[$opEntityId])) {
                Logger::warning('authoauth2: several auth sources are configured for OP ' . $opEntityId
                    . ', initiating logins at it through ' . $byOpEntityId[$opEntityId]
                    . ' and not ' . $name);
                continue;
            }
            $byOpEntityId[$opEntityId] = $name;
        }

        return $byOpEntityId;
    }

    /**
     * @param array<array-key, mixed> $sourceDefinition
     */
    private static function configuredOpEntityId(array $sourceDefinition): ?string
    {
        foreach (['opEntityId', 'issuer'] as $key) {
            $value = $sourceDefinition[$key] ?? null;
            if (is_string($value) && $value !== '') {
                return $value;
            }
        }
        return null;
    }

    /**
     * @param array<string, mixed> $initiationConfig
     * @throws ConfigurationError when the administrator left it unset or unusable
     */
    private static function defaultReturnTo(array $initiationConfig): string
    {
        $defaultReturnTo = $initiationConfig['defaultReturnTo'] ?? null;
        if (!is_string($defaultReturnTo) || $defaultReturnTo === '' || !self::isHttpsUrl($defaultReturnTo)) {
            throw new ConfigurationError(
                'federation.initiateLogin.defaultReturnTo must be set to an https URL when'
                . ' third party initiated login is configured',
            );
        }
        return $defaultReturnTo;
    }

    private static function isHttpsUrl(string $url): bool
    {
        $parts = parse_url($url);
        return $parts !== false
            && ($parts['scheme'] ?? '') === 'https'
            && ($parts['host'] ?? '') !== '';
    }
}
