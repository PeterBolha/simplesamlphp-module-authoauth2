<?php

/**
 * Oauth2 module routes file.
 */

declare(strict_types=1);

use SimpleSAML\Module\authoauth2\Codebooks\RoutesEnum;
use SimpleSAML\Module\authoauth2\Codebooks\LegacyRoutesEnum;
use SimpleSAML\Module\authoauth2\Controller\Oauth2Controller;
use SimpleSAML\Module\authoauth2\Controller\OIDCLogoutController;
use SimpleSAML\Module\authoauth2\Controller\ErrorController;
use SimpleSAML\Module\authoauth2\Controller\FederationController;
use SimpleSAML\Module\authoauth2\Controller\InitiateLoginController;
use SimpleSAML\Module\authoauth2\Controller\Admin\FederationAdminController;
use SimpleSAML\Module\authoauth2\Controller\Admin\FederationTestController;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

/** @psalm-suppress InvalidArgument */
return function (RoutingConfigurator $routes): void {

    // We support both the new and the legacy routes
    // New Routes
    $routes->add(RoutesEnum::Linkback->name, RoutesEnum::Linkback->value)
        ->controller([Oauth2Controller::class, 'linkback']);
    $routes->add(RoutesEnum::Logout->name, RoutesEnum::Logout->value)
        ->controller([OIDCLogoutController::class, 'logout']);
    $routes->add(RoutesEnum::LoggedOut->name, RoutesEnum::LoggedOut->value)
        ->controller([OIDCLogoutController::class, 'loggedout']);
    $routes->add(RoutesEnum::ConsentError->name, RoutesEnum::ConsentError->value)
        ->controller([ErrorController::class, 'consent']);
    $routes->add(RoutesEnum::EntityConfiguration->name, RoutesEnum::EntityConfiguration->value)
        ->controller([FederationController::class, 'entityConfiguration']);
    $routes->add(RoutesEnum::InitiateLogin->name, RoutesEnum::InitiateLogin->value)
        ->controller([InitiateLoginController::class, 'initiate'])
        ->methods(['GET', 'POST']);
    $routes->add(RoutesEnum::AdminStatus->name, RoutesEnum::AdminStatus->value)
        ->controller([FederationAdminController::class, 'status'])
        ->methods(['GET']);
    $routes->add(RoutesEnum::AdminTestTrustChainResolution->name, RoutesEnum::AdminTestTrustChainResolution->value)
        ->controller([FederationTestController::class, 'trustChainResolution'])
        ->methods(['GET', 'POST']);

    // Legacy Routes
    $routes->add(LegacyRoutesEnum::LegacyLinkback->name, LegacyRoutesEnum::LegacyLinkback->value)
        ->controller([Oauth2Controller::class, 'linkback']);
    $routes->add(LegacyRoutesEnum::LegacyLogout->name, LegacyRoutesEnum::LegacyLogout->value)
        ->controller([OIDCLogoutController::class, 'logout']);
    $routes->add(LegacyRoutesEnum::LegacyLoggedOut->name, LegacyRoutesEnum::LegacyLoggedOut->value)
        ->controller([OIDCLogoutController::class, 'loggedout']);
    $routes->add(LegacyRoutesEnum::LegacyConsentError->name, LegacyRoutesEnum::LegacyConsentError->value)
        ->controller([ErrorController::class, 'consent']);
};
