<?php

declare(strict_types=1);

namespace SimpleSAML\Module\authoauth2\Tests\Federation;

use PHPUnit\Framework\TestCase;
use SimpleSAML\Error\BadRequest;
use SimpleSAML\Module\authoauth2\Federation\InitiateLoginValidator;

class InitiateLoginValidatorTest extends TestCase
{
    private const OP = 'https://oidfed-op-demo.incubator.geant.org';
    private const OTHER_OP = 'https://op.example.org';

    /** @param array<string, string> $sources */
    private function validator(array $sources = [], array $allowedTargets = []): InitiateLoginValidator
    {
        return new InitiateLoginValidator($sources, $allowedTargets);
    }

    public function testMinimalRequestResolvesTheConfiguredAuthSource(): void
    {
        $intent = $this->validator([self::OP => 'oidfed-demo'])->validate(['iss' => self::OP]);

        $this->assertSame('oidfed-demo', $intent['authSourceId']);
        $this->assertNull($intent['loginHint']);
        $this->assertNull($intent['targetLinkUri']);
    }

    public function testAllThreeParametersAreCarriedThrough(): void
    {
        $intent = $this->validator(
            [self::OP => 'oidfed-demo'],
            ['https://app.example.org'],
        )->validate([
            'iss' => self::OP,
            'login_hint' => 'student@example.org',
            'target_link_uri' => 'https://app.example.org/return',
        ]);

        $this->assertSame('oidfed-demo', $intent['authSourceId']);
        $this->assertSame('student@example.org', $intent['loginHint']);
        $this->assertSame('https://app.example.org/return', $intent['targetLinkUri']);
    }

    public function testUnrecognisedParametersAreIgnored(): void
    {
        // §4: "Any parameters used that are not understood MUST be ignored by the
        // Client." A redirect_uri from the initiator in particular must not reach
        // the authorization request; our redirect_uri comes from the auth source.
        $intent = $this->validator([self::OP => 'oidfed-demo'])->validate([
            'iss' => self::OP,
            'redirect_uri' => 'https://evil.example.org/steal',
            'response_type' => 'token',
            'whatever' => 'x',
        ]);

        $this->assertSame('oidfed-demo', $intent['authSourceId']);
        $this->assertNull($intent['loginHint']);
        $this->assertNull($intent['targetLinkUri']);
    }

    public function testMissingIssIsRejected(): void
    {
        $this->expectException(BadRequest::class);
        $this->expectExceptionMessage('The iss parameter is required');

        $this->validator([self::OP => 'oidfed-demo'])->validate(['login_hint' => 'someone']);
    }

    public function testEmptyIssIsRejected(): void
    {
        $this->expectException(BadRequest::class);

        $this->validator([self::OP => 'oidfed-demo'])->validate(['iss' => '']);
    }

    public function testNonHttpsIssIsRejected(): void
    {
        $this->expectException(BadRequest::class);
        $this->expectExceptionMessage('must be an https URL');

        $this->validator(['http://op.example.org' => 'insecure'])->validate(['iss' => 'http://op.example.org']);
    }

    public function testIssCarryingQueryOrCredentialsIsRejectedOnShape(): void
    {
        // Refused for the shape alone: an Issuer Identifier has no query, fragment
        // or credentials, so these never reach the lookup even though the host is
        // an OP this installation knows.
        foreach ([self::OP . '?admin=1', self::OP . '#frag', 'https://op:secret@op.example.org'] as $iss) {
            try {
                $this->validator([self::OP => 'oidfed-demo'])->validate(['iss' => $iss]);
                $this->fail('expected a BadRequest for ' . $iss);
            } catch (BadRequest $e) {
                $this->assertStringContainsString('must be an https URL', $e->getReason());
            }
        }
    }

    public function testIssuerIsMatchedExactlyRatherThanByPrefix(): void
    {
        // A trailing slash makes it a different Issuer Identifier, not a spelling
        // of the configured one; accepting it here would mean choosing an OP by
        // something the initiator controls.
        try {
            $this->validator([self::OP => 'oidfed-demo'])->validate(['iss' => self::OP . '/']);
            $this->fail('expected a BadRequest for an issuer with a trailing slash');
        } catch (BadRequest $e) {
            $this->assertStringContainsString('not configured', $e->getReason());
        }
    }

    public function testIssOfAnUnconfiguredOpIsRejected(): void
    {
        try {
            $this->validator([self::OP => 'oidfed-demo'])->validate(['iss' => self::OTHER_OP]);
            $this->fail('expected a BadRequest for an OP nobody configured');
        } catch (BadRequest $e) {
            // getReason(), not getMessage(): SSP's Error wraps the reason into a
            // JSON error-code payload where slashes are escaped.
            $this->assertStringContainsString(self::OTHER_OP, $e->getReason());
        }
    }

    public function testNoConfiguredSourcesMeansNoOpIsAcceptable(): void
    {
        $this->expectException(BadRequest::class);

        $this->validator([])->validate(['iss' => self::OP]);
    }

    public function testRepeatedParameterIsRejectedRatherThanArbitrarilyPicked(): void
    {
        $this->expectException(BadRequest::class);
        $this->expectExceptionMessage('must be given exactly once');

        $this->validator([self::OP => 'oidfed-demo'])->validate(['iss' => [self::OP, self::OTHER_OP]]);
    }

    public function testRepeatedLoginHintIsRejected(): void
    {
        $this->expectException(BadRequest::class);

        $this->validator([self::OP => 'oidfed-demo'])
            ->validate(['iss' => self::OP, 'login_hint' => ['one', 'two']]);
    }

    public function testBlankLoginHintIsTreatedAsAbsent(): void
    {
        $intent = $this->validator([self::OP => 'oidfed-demo'])->validate(['iss' => self::OP, 'login_hint' => '   ']);

        $this->assertNull($intent['loginHint']);
    }

    public function testLoginHintIsTrimmedButOtherwiseUntouched(): void
    {
        // The meaning of login_hint is the OP's to define, so we must not
        // normalise its content (an e-mail is case-insensitive by convention, a
        // username generally is not).
        $intent = $this->validator([self::OP => 'oidfed-demo'])
            ->validate(['iss' => self::OP, 'login_hint' => '  MixedCase@Example.ORG  ']);

        $this->assertSame('MixedCase@Example.ORG', $intent['loginHint']);
    }

    public function testOverlongLoginHintIsRejected(): void
    {
        $this->expectException(BadRequest::class);
        $this->expectExceptionMessage('too long');

        $this->validator([self::OP => 'oidfed-demo'])->validate([
            'iss' => self::OP,
            'login_hint' => str_repeat('a', InitiateLoginValidator::MAX_LOGIN_HINT_LENGTH + 1),
        ]);
    }

    public function testLoginHintOfTheMaximumLengthIsAccepted(): void
    {
        $hint = str_repeat('a', InitiateLoginValidator::MAX_LOGIN_HINT_LENGTH);

        $intent = $this->validator([self::OP => 'oidfed-demo'])
            ->validate(['iss' => self::OP, 'login_hint' => $hint]);

        $this->assertSame($hint, $intent['loginHint']);
    }

    public function testTargetLinkUriOutsideTheAllowlistIsRejected(): void
    {
        $this->expectException(BadRequest::class);
        $this->expectExceptionMessage('not an allowed target');

        $this->validator([self::OP => 'oidfed-demo'], ['https://app.example.org'])
            ->validate(['iss' => self::OP, 'target_link_uri' => 'https://evil.example.org/return']);
    }

    public function testTargetLinkUriIsRejectedWhenNothingIsAllowlisted(): void
    {
        $this->expectException(BadRequest::class);
        $this->expectExceptionMessage('allowedTargets');

        $this->validator([self::OP => 'oidfed-demo'])
            ->validate(['iss' => self::OP, 'target_link_uri' => 'https://app.example.org/return']);
    }

    public function testTargetLinkUriMustBeAUrl(): void
    {
        $this->expectException(BadRequest::class);

        $this->validator([self::OP => 'oidfed-demo'], ['https://app.example.org'])
            ->validate(['iss' => self::OP, 'target_link_uri' => 'app.example.org/return']);
    }
}
