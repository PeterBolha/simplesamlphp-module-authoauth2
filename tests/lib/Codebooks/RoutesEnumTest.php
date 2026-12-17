<?php

declare(strict_types=1);

namespace SimpleSAML\Module\authoauth2\Tests\Codebooks;

use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\authoauth2\Codebooks\RoutesEnum;

class RoutesEnumTest extends TestCase
{
    public function testLinkbackEnum(): void
    {
        $this->assertEquals('linkback', RoutesEnum::Linkback->value);
    }

    public function testLogoutEnum(): void
    {
        $this->assertEquals('logout', RoutesEnum::Logout->value);
    }

    public function testLoggedOutEnum(): void
    {
        $this->assertEquals('loggedout', RoutesEnum::LoggedOut->value);
    }

    public function testConsentErrorEnum(): void
    {
        $this->assertEquals('errors/consent', RoutesEnum::ConsentError->value);
    }

    public function testEntityConfigurationEnum(): void
    {
        $this->assertEquals('.well-known/openid-federation', RoutesEnum::EntityConfiguration->value);
    }

    public function testInitiateLoginEnum(): void
    {
        $this->assertEquals('initiate', RoutesEnum::InitiateLogin->value);
    }

    public function testAdminStatusEnum(): void
    {
        $this->assertEquals('admin/status', RoutesEnum::AdminStatus->value);
    }

    public function testAdminTestTrustChainResolutionEnum(): void
    {
        $this->assertEquals('admin/test/trust-chain-resolution', RoutesEnum::AdminTestTrustChainResolution->value);
    }

    public function testAllEnumCases(): void
    {
        $expected = [
            'Linkback' => 'linkback',
            'Logout' => 'logout',
            'LoggedOut' => 'loggedout',
            'ConsentError' => 'errors/consent',
            'EntityConfiguration' => '.well-known/openid-federation',
            'InitiateLogin' => 'initiate',
            'AdminStatus' => 'admin/status',
            'AdminTestTrustChainResolution' => 'admin/test/trust-chain-resolution',
        ];

        foreach (RoutesEnum::cases() as $case) {
            $this->assertSame($expected[$case->name], $case->value);
        }
    }
}
