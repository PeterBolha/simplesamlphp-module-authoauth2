<?php

declare(strict_types=1);

namespace SimpleSAML\Module\authoauth2\Tests\Controller;

use PHPUnit\Framework\TestCase;
use SimpleSAML\Error\BadRequest;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Error\NotFound;
use SimpleSAML\Module\authoauth2\Controller\InitiateLoginController;
use SimpleSAML\OpenID\Codebooks\ParamsEnum;
use Symfony\Component\HttpFoundation\Request;

// Unless we declare the class here, it is not recognized by phpcs
class InitiateLoginControllerDouble extends InitiateLoginController
{
    /** @var array{authSourceId: string, params: array<string, mixed>}|null */
    public ?array $startedLogin = null;

    /** @var list<string> */
    public array $sentHeaders = [];

    /** @var array<string, mixed>|null */
    private ?array $initiationConfig = null;

    /** @var array<string, string> */
    private array $authSourceMap = [];

    /**
     * @param array<string, mixed>|null $initiationConfig null keeps the real, config-driven behaviour
     * @param array<string, string> $authSourceMap
     */
    public function configure(?array $initiationConfig, array $authSourceMap): void
    {
        $this->initiationConfig = $initiationConfig;
        $this->authSourceMap = $authSourceMap;
    }

    protected function initiationConfig(): array
    {
        return $this->initiationConfig ?? parent::initiationConfig();
    }

    protected function authSourcesByOpEntityId(): array
    {
        return $this->authSourceMap;
    }

    protected function sendAntiFramingHeaders(): void
    {
        // header() is a no-op under the CLI SAPI, so record what would be sent.
        $this->sentHeaders = $this->antiFramingHeaders();
    }

    protected function startLogin(string $authSourceId, array $params): void
    {
        // The real one never returns; stop here so the test can assert on the call.
        $this->startedLogin = ['authSourceId' => $authSourceId, 'params' => $params];
    }

    /**
     * @return array<string, mixed>
     */
    public function inspectLoginParameters(?string $loginHint): array
    {
        return $this->loginParameters('https://app.example.org/after', $loginHint);
    }
}

// phpcs:ignore PSR1.Classes.ClassDeclaration.MultipleClasses
class InitiateLoginControllerTest extends TestCase
{
    private const OP = 'https://oidfed-op-demo.incubator.geant.org';
    private const INITIATE_URL = 'https://rp.example.org/module.php/authoauth2/initiate';

    /**
     * @param array<string, mixed>|null $initiationConfig
     * @param array<string, string> $authSourceMap
     */
    private function controller(
        ?array $initiationConfig = null,
        array $authSourceMap = [],
    ): InitiateLoginControllerDouble {
        $controller = new InitiateLoginControllerDouble();
        $controller->configure($initiationConfig, $authSourceMap);
        return $controller;
    }

    /** @param array<string, string> $initiationConfig */
    private function enabledConfig(array $overrides = []): array
    {
        return $overrides + [
            'defaultReturnTo' => 'https://app.example.org/home',
            'allowedTargets' => ['https://app.example.org'],
        ];
    }

    private function getRequest(array $params): Request
    {
        return Request::create(self::INITIATE_URL, 'GET', $params);
    }

    public function testEndpointIsNotFoundWhenInitiationIsNotConfigured(): void
    {
        // The real initiationConfig() reads authoauth2.php, which the test
        // config dir does not provide: an unconfigured instance must not
        // advertise the endpoint at all.
        $controller = new InitiateLoginController();

        $this->expectException(NotFound::class);

        $controller->initiate($this->getRequest(['iss' => self::OP]));
    }

    public function testGetInitiationStartsTheConfiguredAuthSource(): void
    {
        $controller = $this->controller($this->enabledConfig(), [self::OP => 'oidfed-demo']);

        $controller->initiate($this->getRequest([
            'iss' => self::OP,
            'login_hint' => 'student@example.org',
            'target_link_uri' => 'https://app.example.org/return',
        ]));

        $this->isNotNull($controller->startedLogin);
        $this->assertSame('oidfed-demo', $controller->startedLogin['authSourceId']);
        $this->assertSame('https://app.example.org/return', $controller->startedLogin['params']['ReturnTo']);
        $this->assertSame(
            'student@example.org',
            $controller->startedLogin['params']['oidc:' . ParamsEnum::LoginHint->value],
        );
    }

    public function testPostInitiationIsAcceptedIdentically(): void
    {
        // §4: the parameters "can either be passed as query parameters using the
        // HTTP GET method or be passed as HTML form values".
        $controller = $this->controller($this->enabledConfig(), [self::OP => 'oidfed-demo']);

        $request = Request::create(
            self::INITIATE_URL,
            'POST',
            ['iss' => self::OP, 'login_hint' => 'student@example.org'],
        );
        $controller->initiate($request);

        $this->isNotNull($controller->startedLogin);
        $this->assertSame('oidfed-demo', $controller->startedLogin['authSourceId']);
        $this->assertSame(
            'student@example.org',
            $controller->startedLogin['params']['oidc:' . ParamsEnum::LoginHint->value],
        );
    }

    public function testConfiguredDefaultReturnToIsUsedWhenNoTargetIsGiven(): void
    {
        $controller = $this->controller($this->enabledConfig(), [self::OP => 'oidfed-demo']);

        $controller->initiate($this->getRequest(['iss' => self::OP]));

        $this->isNotNull($controller->startedLogin);
        $this->assertSame('https://app.example.org/home', $controller->startedLogin['params']['ReturnTo']);
        $this->assertArrayNotHasKey(
            'oidc:' . ParamsEnum::LoginHint->value,
            $controller->startedLogin['params'],
        );
    }

    public function testPostDataIsNotCarriedIntoTheReturnUrl(): void
    {
        $controller = $this->controller($this->enabledConfig(), [self::OP => 'oidfed-demo']);

        $controller->initiate($this->getRequest(['iss' => self::OP]));

        $this->isNotNull($controller->startedLogin);
        $this->assertFalse($controller->startedLogin['params']['KeepPost']);
    }

    public function testResponsesAreNotFrameable(): void
    {
        $controller = $this->controller($this->enabledConfig(), [self::OP => 'oidfed-demo']);

        $controller->initiate($this->getRequest(['iss' => self::OP]));

        $this->assertNotEmpty($controller->sentHeaders);
        $this->assertContains("Content-Security-Policy: frame-ancestors 'none'", $controller->sentHeaders);
        $this->assertContains('X-Frame-Options: DENY', $controller->sentHeaders);
    }

    public function testUnknownOpIsRejectedWithoutStartingAnyLogin(): void
    {
        $controller = $this->controller($this->enabledConfig(), [self::OP => 'oidfed-demo']);

        try {
            $controller->initiate($this->getRequest(['iss' => 'https://some-other-op.example.org']));
            $this->fail('expected a BadRequest for an unconfigured OP');
        } catch (BadRequest $e) {
            $this->assertStringContainsString('some-other-op.example.org', $e->getReason());
        }
        $this->assertNull($controller->startedLogin);
    }

    public function testForeignTargetLinkUriIsRejectedWithoutStartingAnyLogin(): void
    {
        $controller = $this->controller($this->enabledConfig(), [self::OP => 'oidfed-demo']);

        $this->expectException(BadRequest::class);

        try {
            $controller->initiate($this->getRequest([
                'iss' => self::OP,
                'target_link_uri' => 'https://evil.example.org/phishing',
            ]));
        } catch (BadRequest $e) {
            $this->assertNull($controller->startedLogin);
            throw $e;
        }
        $this->fail('expected a BadRequest for an off-allowlist target_link_uri');
    }

    public function testMissingIssuerIsRejectedWithoutStartingAnyLogin(): void
    {
        $controller = $this->controller($this->enabledConfig(), [self::OP => 'oidfed-demo']);

        $this->expectException(BadRequest::class);

        try {
            $controller->initiate($this->getRequest(['login_hint' => 'someone@example.org']));
        } catch (BadRequest $e) {
            $this->assertNull($controller->startedLogin);
            throw $e;
        }
    }

    public function testMissingDefaultReturnToIsAConfigurationError(): void
    {
        $controller = $this->controller(['allowedTargets' => []], [self::OP => 'oidfed-demo']);

        $this->expectException(ConfigurationError::class);

        $controller->initiate($this->getRequest(['iss' => self::OP]));
    }

    public function testLoginHintTravelsAsAnAuthorizationRequestParameter(): void
    {
        // The 'oidc:' prefix is what OpenIDConnect::getAuthorizeOptionsFromState()
        // turns into an authorization request parameter; if this key ever changes,
        // the hint is dropped silently on its way to the OP.
        $controller = $this->controller();

        $params = $controller->inspectLoginParameters('student@example.org');

        $this->assertSame('student@example.org', $params['oidc:login_hint']);
        $this->assertSame('https://app.example.org/after', $params['ReturnTo']);
    }

    private function isNotNull(mixed $value): void
    {
        $this->assertNotNull($value, 'the login should have been started');
    }
}
