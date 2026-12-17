<?php

declare(strict_types=1);

namespace SimpleSAML\Module\authoauth2\Federation;

/**
 * Decides whether a URL may be used as the target_link_uri of a third party
 * initiated login. OpenID Connect Core 1.0 §4 is explicit about why this
 * exists: "RPs MUST verify the value of the target_link_uri to prevent being
 * used as an open redirector to external sites."
 *
 * A candidate is accepted when it is an https URL, without credentials or a
 * fragment, on the same origin as a configured prefix and whose path is that
 * prefix's path or something below it. An empty allowlist accepts nothing, so a
 * misconfigured installation cannot redirect off-box by default.
 *
 * Comparing origins structurally rather than with a raw string prefix is
 * deliberate: str_starts_with() would accept https://rp.example.org.evil.invalid/
 * for the configured prefix https://rp.example.org.
 */
class RedirectTargetAllowlist
{
    private const SCHEME = 'https';

    /** @var list<array{origin: string, path: string}> */
    private readonly array $entries;

    /**
     * @param mixed $allowedPrefixes list of https URLs; the path of each, if any,
     *                               acts as a directory prefix. Junk entries are
     *                               dropped rather than fataling, so one typo in
     *                               a long list does not disable the endpoint.
     */
    public function __construct(mixed $allowedPrefixes)
    {
        $entries = [];
        foreach (is_array($allowedPrefixes) ? $allowedPrefixes : [] as $prefix) {
            if (!is_string($prefix)) {
                continue;
            }
            $entry = self::parsePrefix($prefix);
            if ($entry !== null) {
                $entries[] = $entry;
            }
        }
        $this->entries = $entries;
    }

    public function isEmpty(): bool
    {
        return $this->entries === [];
    }

    /**
     * Whether $url may be redirected to after a login this object's configuration allows.
     */
    public function accepts(string $url): bool
    {
        $location = self::parseLocation($url);
        if ($location === null) {
            return false;
        }

        foreach ($this->entries as $entry) {
            if ($entry['origin'] !== $location['origin']) {
                continue;
            }
            if ($entry['path'] === '' || $location['path'] === $entry['path']) {
                return true;
            }
            if (str_starts_with($location['path'], $entry['path'] . '/')) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array{origin: string, path: string}|null
     */
    private static function parsePrefix(string $prefix): ?array
    {
        $parts = parse_url(trim($prefix));
        if ($parts === false) {
            return null;
        }
        // A prefix is a location, not a full URL: no query, fragment or credentials.
        if (
            ($parts['scheme'] ?? '') !== self::SCHEME
            || ($parts['host'] ?? '') === ''
            || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['query']) || isset($parts['fragment'])
        ) {
            return null;
        }

        // Note the explicit null check: falling back to '' here would widen the
        // entry to the whole origin, which is the opposite of fail closed.
        $path = self::normalizePath($parts['path'] ?? '');
        if ($path === null) {
            return null;
        }

        return ['origin' => self::originOf($parts), 'path' => $path];
    }

    /**
     * @return array{origin: string, path: string}|null
     */
    private static function parseLocation(string $url): ?array
    {
        $parts = parse_url($url);
        if ($parts === false) {
            return null;
        }
        // Credentials in a redirect target are a smuggling vector; a fragment is
        // never something the RP can act on server side.
        if (
            ($parts['scheme'] ?? '') !== self::SCHEME
            || ($parts['host'] ?? '') === ''
            || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['fragment'])
        ) {
            return null;
        }
        $path = self::normalizePath($parts['path'] ?? '');
        if ($path === null) {
            return null;
        }

        return ['origin' => self::originOf($parts), 'path' => $path];
    }

    /**
     * @param array<string, mixed> $parts
     */
    private static function originOf(array $parts): string
    {
        $host = strtolower((string)$parts['host']);
        $port = isset($parts['port']) ? (int)$parts['port'] : 443;
        return self::SCHEME . '://' . $host . ($port === 443 ? '' : ':' . $port);
    }

    /**
     * Collapse duplicate slashes and a trailing slash, and refuse paths that try
     * to walk out of the configured prefix with dot segments.
     *
     * @return string|null normalized path ('' for the origin root), or null when
     *                     the path contains dot segments
     */
    private static function normalizePath(string $path): ?string
    {
        foreach (explode('/', $path) as $segment) {
            if ($segment === '.' || $segment === '..') {
                return null;
            }
        }

        return rtrim(preg_replace('#/+#', '/', $path) ?? $path, '/');
    }
}
