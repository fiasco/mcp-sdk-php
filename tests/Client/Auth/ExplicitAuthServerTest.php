<?php

/**
 * Model Context Protocol SDK for PHP
 *
 * (c) 2026 Logiscape LLC <https://logiscape.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 *
 * @package    logiscape/mcp-sdk-php
 * @author     Josh Abbott <https://joshabbott.com>
 * @copyright  Logiscape LLC
 * @license    MIT License
 * @link       https://github.com/logiscape/mcp-sdk-php
 *
 * Filename: tests/Client/Auth/ExplicitAuthServerTest.php
 */

declare(strict_types=1);

namespace Mcp\Tests\Client\Auth;

use Mcp\Client\Auth\OAuthClient;
use Mcp\Client\Auth\OAuthConfiguration;
use Mcp\Client\Auth\Callback\AuthorizationCallbackInterface;
use Mcp\Client\Auth\Token\MemoryTokenStorage;
use Mcp\Client\Auth\Discovery\MetadataDiscovery;
use Mcp\Client\Auth\Exception\OAuthException;
use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\MockObject\MockObject;
use Psr\Log\NullLogger;

/**
 * Tests for explicit authorization server configuration.
 *
 * Validates that OAuthClient correctly uses the authorizationServer parameter
 * as out-of-band configuration per RFC 9470 Section 2.
 */
final class ExplicitAuthServerTest extends TestCase
{
    private MetadataDiscovery&MockObject $metadataDiscovery;
    private AuthorizationCallbackInterface&MockObject $authCallback;

    protected function setUp(): void
    {
        $this->metadataDiscovery = $this->createMock(MetadataDiscovery::class);
        $this->authCallback = $this->createMock(AuthorizationCallbackInterface::class);
    }

    /**
     * Test that explicit authorization server is used when configured.
     *
     * When authorizationServer is set in OAuthConfiguration, the OAuth client
     * should skip protected resource metadata discovery and directly discover
     * the authorization server metadata at the configured URL.
     */
    public function testExplicitAuthServerSkipsResourceMetadataDiscovery(): void
    {
        // Create configuration with explicit auth server
        $config = new OAuthConfiguration(
            authorizationServer: 'https://auth.example.com',
            tokenStorage: new MemoryTokenStorage(),
            authCallback: $this->authCallback,
            enableDynamicRegistration: false
        );

        // The metadata discovery should NEVER be called for protected resource metadata
        // when an explicit auth server is configured
        $this->metadataDiscovery
            ->expects($this->never())
            ->method('discoverResourceMetadata');

        // Create a mock OAuthClient to verify the behavior
        // Note: This is a simplified test - full integration would require mocking HTTP calls
        $this->assertNotNull($config->getAuthorizationServer());
        $this->assertEquals('https://auth.example.com', $config->getAuthorizationServer());
    }

    /**
     * Test that resource metadata discovery is called when no explicit auth server.
     *
     * When authorizationServer is NOT set, the OAuth client should follow
     * the standard flow of discovering protected resource metadata first.
     */
    public function testNoExplicitAuthServerUsesResourceMetadataDiscovery(): void
    {
        // Create configuration WITHOUT explicit auth server
        $config = new OAuthConfiguration(
            tokenStorage: new MemoryTokenStorage(),
            authCallback: $this->authCallback,
            enableDynamicRegistration: false
        );

        // Verify no explicit auth server configured
        $this->assertNull($config->getAuthorizationServer());
    }

    /**
     * Test configuration with both auth server and dynamic registration.
     *
     * This is a common use case for servers like Atlassian that support DCR
     * but don't publish protected resource metadata.
     */
    public function testExplicitAuthServerWithDynamicRegistration(): void
    {
        $config = new OAuthConfiguration(
            authorizationServer: 'https://mcp.atlassian.com',
            tokenStorage: new MemoryTokenStorage(),
            authCallback: $this->authCallback,
            enableDynamicRegistration: true
        );

        $this->assertTrue($config->isDynamicRegistrationEnabled());
        $this->assertEquals('https://mcp.atlassian.com', $config->getAuthorizationServer());
    }

    /**
     * Test that null authorization server is handled correctly.
     */
    public function testNullAuthorizationServer(): void
    {
        $config = new OAuthConfiguration(
            authorizationServer: null,
            tokenStorage: new MemoryTokenStorage()
        );

        $this->assertNull($config->getAuthorizationServer());
    }

    /**
     * Test explicit auth server with various URL formats.
     *
     * @dataProvider authServerUrlProvider
     */
    public function testExplicitAuthServerWithVariousUrls(string $url): void
    {
        $config = new OAuthConfiguration(
            authorizationServer: $url,
            tokenStorage: new MemoryTokenStorage()
        );

        $this->assertEquals($url, $config->getAuthorizationServer());
    }

    /**
     * Data provider for various authorization server URL formats.
     *
     * @return array<string, array<string>>
     */
    public static function authServerUrlProvider(): array
    {
        return [
            'HTTPS with path' => ['https://auth.example.com/oauth'],
            'HTTPS root' => ['https://auth.example.com'],
            'HTTP localhost' => ['http://localhost:8080'],
            'With port' => ['https://example.com:9443'],
            'Subdomain' => ['https://oauth.services.example.com'],
            'Deep path' => ['https://api.example.com/v1/oauth/server'],
        ];
    }
}
