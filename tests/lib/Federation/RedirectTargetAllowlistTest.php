<?php

declare(strict_types=1);

namespace SimpleSAML\Module\authoauth2\Tests\Federation;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\authoauth2\Federation\RedirectTargetAllowlist;

/**
 * The target_link_uri check is the one place in third party initiated login
 * where a mistake turns this RP into an open redirector, so the boundary cases
 * are the point of these tests rather than an afterthought.
 */
class RedirectTargetAllowlistTest extends TestCase
{
    public function testEmptyAllowlistAcceptsNothing(): void
    {
        $allowlist = new RedirectTargetAllowlist([]);

        $this->assertTrue($allowlist->isEmpty());
        $this->assertFalse($allowlist->accepts('https://app.example.org/return'));
    }

    public function testOriginPrefixCoversItsOwnOrigin(): void
    {
        $allowlist = new RedirectTargetAllowlist(['https://app.example.org']);

        $this->assertFalse($allowlist->isEmpty());
        $this->assertTrue($allowlist->accepts('https://app.example.org'));
        $this->assertTrue($allowlist->accepts('https://app.example.org/'));
        $this->assertTrue($allowlist->accepts('https://app.example.org/return'));
        $this->assertTrue($allowlist->accepts('https://app.example.org/deep/path?id=7'));
        $this->assertTrue($allowlist->accepts('https://APP.Example.ORG/return'));
    }

    public function testPathPrefixRequiresAPathSegmentBoundary(): void
    {
        $allowlist = new RedirectTargetAllowlist(['https://app.example.org/return/']);

        $this->assertTrue($allowlist->accepts('https://app.example.org/return'));
        $this->assertTrue($allowlist->accepts('https://app.example.org/return/'));
        $this->assertTrue($allowlist->accepts('https://app.example.org/return/after/login'));
        // Sibling paths that merely share a string prefix must not pass.
        $this->assertFalse($allowlist->accepts('https://app.example.org/return-after-login'));
        $this->assertFalse($allowlist->accepts('https://app.example.org/'));
    }

    /**
     * @param list<string> $allowed
     */
    #[DataProvider('rejectedTargetProvider')]
    public function testRejectsDangerousOrForeignTargets(array $allowed, string $target): void
    {
        $this->assertFalse((new RedirectTargetAllowlist($allowed))->accepts($target));
    }

    /**
     * @return array<string, array{0: list<string>, 1: string}>
     */
    public static function rejectedTargetProvider(): array
    {
        return [
            'another host' => [['https://app.example.org'], 'https://evil.example.net/return'],
            // The classic bypass of a naive str_starts_with() comparison.
            'lookalike host' => [['https://app.example.org'], 'https://app.example.org.evil.invalid/return'],
            'subdomain lookalike' => [['https://app.example.org'], 'https://evilapp.example.org/return'],
            'not https' => [['https://app.example.org'], 'http://app.example.org/return'],
            'different port' => [['https://app.example.org'], 'https://app.example.org:8443/return'],
            'credentials in the url' => [['https://app.example.org'], 'https://admin:secret@app.example.org/return'],
            'dot segments' => [['https://app.example.org/return'], 'https://app.example.org/return/../../evil'],
            'dot segments in the prefix position' => [['https://app.example.org'], 'https://app.example.org/./x'],
            'protocol relative looking' => [['https://app.example.org'], '//app.example.org/return'],
            'not a url' => [['https://app.example.org'], 'app.example.org/return'],
            'empty' => [['https://app.example.org'], ''],
            'scheme case mismatch only' => [['https://app.example.org'], 'HTTPS://app.example.org/return'],
        ];
    }

    public function testPortsArePartOfTheOrigin(): void
    {
        $allowlist = new RedirectTargetAllowlist(['https://app.example.org:8443/return']);

        $this->assertTrue($allowlist->accepts('https://app.example.org:8443/return'));
        $this->assertFalse($allowlist->accepts('https://app.example.org/return'));
    }

    public function testUnusablePrefixesAreDroppedRatherThanWideningTheAllowlist(): void
    {
        // A prefix with dot segments must not degrade into "whole origin allowed".
        $allowlist = new RedirectTargetAllowlist([
            'https://app.example.org/../',
            'http://app.example.org',
            'https://app.example.org?q=1',
            'https://app.example.org#f',
            42,
            '',
        ]);

        $this->assertTrue($allowlist->isEmpty());
        $this->assertFalse($allowlist->accepts('https://app.example.org/return'));
    }

    public function testNonArrayConfigurationIsTreatedAsNoConfiguration(): void
    {
        /** @psalm-suppress InvalidArgument the constructor takes mixed on purpose */
        $allowlist = new RedirectTargetAllowlist('https://app.example.org');

        $this->assertTrue($allowlist->isEmpty());
    }

    public function testNonHttpsPrefixCannotBeAdded(): void
    {
        $allowlist = new RedirectTargetAllowlist(['http://app.example.org']);

        $this->assertTrue($allowlist->isEmpty());
        $this->assertFalse($allowlist->accepts('http://app.example.org/return'));
    }
}
