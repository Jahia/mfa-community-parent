package org.jahia.modules.upa.mfa.extensions.internal;

import org.jahia.modules.upa.mfa.extensions.MfaGlobalPolicy;
import org.junit.Test;

import javax.servlet.http.HttpServletRequest;
import java.lang.reflect.Proxy;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.jahia.modules.upa.mfa.extensions.internal.MfaLoginGateDecision.isCmsLogin;
import static org.jahia.modules.upa.mfa.extensions.internal.MfaLoginGateDecision.isIpLiteral;
import static org.jahia.modules.upa.mfa.extensions.internal.MfaLoginGateDecision.isWhitelisted;
import static org.jahia.modules.upa.mfa.extensions.internal.MfaLoginGateDecision.parseWhitelist;
import static org.jahia.modules.upa.mfa.extensions.internal.MfaLoginGateDecision.resolveClientIp;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * The shared /cms/login gating decision: whitelist matching (the client IP - first X-Forwarded-For
 * entry when trusted - must match a configured address or CIDR block; never DNS-resolved, mixed
 * IPv4/IPv6 never match), the gating that follows the global enforcement policy, the
 * X-Forwarded-For trust switch, resilience to Tomcat's {@code RemoteIpValve} rewriting
 * {@code getRemoteAddr()} from a forged header (GHSA-4v3g-mcmj-83fp), and login-URL resolution.
 */
public class MfaLoginGateDecisionTest {

    // --- Whitelist parsing -------------------------------------------------------------

    @Test
    public void parsesCommaSeparatedEntriesAndTrims() {
        List<String> entries = parseWhitelist("203.0.113.7 , 10.0.0.0/8,2001:db8::/32");
        assertEquals(Arrays.asList("203.0.113.7", "10.0.0.0/8", "2001:db8::/32"), entries);
    }

    @Test
    public void blankOrNullWhitelistIsEmpty() {
        assertTrue(parseWhitelist(null).isEmpty());
        assertTrue(parseWhitelist("").isEmpty());
        assertTrue(parseWhitelist("  ,  ,").isEmpty());
    }

    @Test
    public void invalidEntriesAreDropped() {
        // hostnames, garbage, out-of-range prefixes must be ignored (and logged), not crash
        List<String> entries = parseWhitelist("evil.example.com, 10.0.0.0/99, not-an-ip, 192.168.1.1");
        assertEquals(Collections.singletonList("192.168.1.1"), entries);
    }

    // --- Exact address matching --------------------------------------------------------

    @Test
    public void exactIpv4Match() {
        List<String> wl = parseWhitelist("203.0.113.7");
        assertTrue(isWhitelisted("203.0.113.7", wl));
        assertFalse(isWhitelisted("203.0.113.8", wl));
    }

    @Test
    public void exactIpv6MatchIsFormInsensitive() {
        List<String> wl = parseWhitelist("2001:db8::1");
        assertTrue("compressed and expanded forms are the same address",
                isWhitelisted("2001:0db8:0000:0000:0000:0000:0000:0001", wl));
        assertFalse(isWhitelisted("2001:db8::2", wl));
    }

    // --- CIDR matching ------------------------------------------------------------------

    @Test
    public void ipv4CidrBoundaries() {
        List<String> wl = parseWhitelist("10.1.2.0/24");
        assertTrue(isWhitelisted("10.1.2.0", wl));
        assertTrue(isWhitelisted("10.1.2.255", wl));
        assertFalse(isWhitelisted("10.1.3.0", wl));
        assertFalse(isWhitelisted("10.1.1.255", wl));
    }

    @Test
    public void ipv4CidrNonOctetAlignedPrefix() {
        List<String> wl = parseWhitelist("192.168.0.0/22"); // covers 192.168.0.0 - 192.168.3.255
        assertTrue(isWhitelisted("192.168.3.255", wl));
        assertFalse(isWhitelisted("192.168.4.0", wl));
    }

    @Test
    public void ipv6CidrPrefix() {
        List<String> wl = parseWhitelist("2001:db8::/32");
        assertTrue(isWhitelisted("2001:db8:ffff::1", wl));
        assertFalse(isWhitelisted("2001:db9::1", wl));
    }

    @Test
    public void mixedFamiliesNeverMatch() {
        assertFalse("a v4 client must not match a v6 block",
                isWhitelisted("10.0.0.1", parseWhitelist("2001:db8::/32")));
        assertFalse("a v6 client must not match a v4 block",
                isWhitelisted("2001:db8::1", parseWhitelist("10.0.0.0/8")));
    }

    // --- Hostility of the client value ---------------------------------------------------

    @Test
    public void hostnamesAndGarbageNeverMatchAndAreNeverResolved() {
        List<String> wl = parseWhitelist("10.0.0.0/8");
        assertFalse(isWhitelisted("evil.example.com", wl));
        assertFalse(isWhitelisted("localhost", wl));
        assertFalse(isWhitelisted("", wl));
        assertFalse(isWhitelisted(null, wl));
        assertFalse(isWhitelisted("10.0.0.1; DROP TABLE", wl));
    }

    @Test
    public void emptyWhitelistMatchesNothing() {
        assertFalse(isWhitelisted("127.0.0.1", Collections.emptyList()));
    }

    @Test
    public void ipLiteralDetection() {
        assertTrue(isIpLiteral("192.168.1.1"));
        assertTrue(isIpLiteral("::1"));
        assertTrue(isIpLiteral("::ffff:192.0.2.1")); // v4-mapped v6
        assertFalse("hex-only hostnames must not be treated as IPs", isIpLiteral("abcdef"));
        assertFalse("out-of-range octets must not fall through to DNS", isIpLiteral("192.168.1.256"));
        assertFalse(isIpLiteral("example.com"));
        assertFalse(isIpLiteral(null));
        assertFalse(isIpLiteral(""));
    }

    // --- Gating decision: the global enforcement policy -------------------------------------

    @Test
    public void isGated_falseWhenEnforcementInactive() {
        assertFalse(decisionWith("").isGated());
    }

    @Test
    public void isGated_trueWhenAFactorIsEnforced() {
        assertTrue(decisionWith("totp").isGated());
    }

    @Test
    public void isGated_trueWhenSeveralFactorsAreEnforced() {
        assertTrue(decisionWith("totp,webauthn").isGated());
    }

    @Test
    public void isGated_followsALiveChangeOfThePolicy() {
        MfaGlobalPolicy policy = policyEnforcing("");
        MfaLoginGateDecision decision = new MfaLoginGateDecision();
        decision.setGlobalPolicy(policy);
        assertFalse(decision.isGated());

        policy.activate(enforcedFactorsProperties("totp"));
        assertTrue(decision.isGated());

        policy.activate(enforcedFactorsProperties(""));
        assertFalse(decision.isGated());
    }

    // --- isCmsLogin recognition ----------------------------------------------------------

    @Test
    public void isCmsLoginRecognizesTheDefaultEndpoint() {
        assertTrue(isCmsLogin("/cms/login", ""));
        assertTrue("a query string does not change the endpoint", isCmsLogin("/cms/login?site=x", ""));
        assertTrue("context path is stripped", isCmsLogin("/ctx/cms/login", "/ctx"));
        assertFalse(isCmsLogin("/sites/mySite/login.html", ""));
        assertFalse(isCmsLogin("/cms/logout", ""));
        assertFalse(isCmsLogin(null, ""));
    }

    // --- Login URL resolution ------------------------------------------------------------

    @Test
    public void resolveDistinctLoginUrl_returnsConfiguredCustomPage() {
        MfaLoginGateDecision decision = decisionWith("totp", "/sites/mySite/login.html");
        assertEquals("/sites/mySite/login.html", decision.resolveDistinctLoginUrl(loginRequest()));
        assertFalse(decision.isCmsLoginConfigured(loginRequest()));
    }

    @Test
    public void resolveDistinctLoginUrl_nullWhenCmsLoginConfigured() {
        MfaLoginGateDecision decision = decisionWith("totp", "/cms/login");
        assertNull("redirecting to /cms/login would loop", decision.resolveDistinctLoginUrl(loginRequest()));
        assertTrue(decision.isCmsLoginConfigured(loginRequest()));
    }

    @Test
    public void resolveDistinctLoginUrl_nullWhenNothingConfigured() {
        MfaLoginGateDecision decision = decisionWith("totp");
        assertNull(decision.resolveDistinctLoginUrl(loginRequest()));
        assertFalse(decision.isCmsLoginConfigured(loginRequest()));
    }

    // --- X-Forwarded-For trust (loginGate.trustForwardedFor) ----------------------------------

    @Test
    public void resolveClientIp_trustsForwardedForByDefault() {
        HttpServletRequest request = requestWith("203.0.113.9", "198.51.100.23");
        assertEquals("the first XFF entry wins when trusted", "203.0.113.9", resolveClientIp(request, true));
    }

    @Test
    public void resolveClientIp_ignoresForwardedForWhenNotTrusted() {
        HttpServletRequest request = requestWith("203.0.113.9", "198.51.100.23");
        assertEquals("the spoofable header is ignored - socket address is used",
                "198.51.100.23", resolveClientIp(request, false));
    }

    @Test
    public void resolveClientIp_usesSocketAddressWhenNoHeader() {
        HttpServletRequest request = requestWith(null, "198.51.100.23");
        assertEquals("198.51.100.23", resolveClientIp(request, true));
        assertEquals("198.51.100.23", resolveClientIp(request, false));
    }

    @Test
    public void isClientWhitelisted_forgedHeaderIgnoredWhenNotTrusted() {
        // Whitelist the proxy IP; an attacker forges X-Forwarded-For: <whitelisted> from a
        // non-whitelisted socket. With trustForwardedFor=false the decision must NOT whitelist them.
        MfaLoginGateDecision decision = decisionWith("totp");
        Map<String, Object> props = new HashMap<>();
        props.put("enforcedFactors", "totp");
        props.put(MfaLoginGateDecision.CONFIG_GATE_WHITELIST, "203.0.113.9");
        props.put(MfaLoginGateDecision.CONFIG_TRUST_FORWARDED_FOR, "false");
        decision.activate(props);
        assertFalse("forged XFF must be ignored",
                decision.isClientWhitelisted(requestWith("203.0.113.9", "198.51.100.23")));
    }

    @Test
    public void isClientWhitelisted_trustedHeaderMatchesWhitelist() {
        MfaLoginGateDecision decision = decisionWith("totp");
        Map<String, Object> props = new HashMap<>();
        props.put("enforcedFactors", "totp");
        props.put(MfaLoginGateDecision.CONFIG_GATE_WHITELIST, "203.0.113.9");
        // trustForwardedFor now defaults to false (SEC-135); explicitly opt in to trust the header
        // (i.e. deployed behind a proxy that overwrites X-Forwarded-For).
        props.put(MfaLoginGateDecision.CONFIG_TRUST_FORWARDED_FOR, "true");
        decision.activate(props);
        assertTrue(decision.isClientWhitelisted(requestWith("203.0.113.9", "198.51.100.23")));
    }

    // --- Basic-auth gating (loginGate.gateBasicAuth) ------------------------------------------
    //
    // SEC-285. An Authorization: Basic password is a single factor, so while enforcement is armed
    // it is a complete second-factor bypass on every endpoint - exactly the flaw the /cms/login
    // block closes for the form shape. It therefore defaults to ON, and the absent / unreadable
    // readings must land on the same side: a gate that silently disarms itself because a value did
    // not parse is not a gate. The key stays settable to false, because that is the operator's
    // documented way back when arming it cut an integration they cannot yet migrate.

    @Test
    public void basicAuthGate_isOnWhenTheKeyIsAbsent() {
        MfaLoginGateDecision decision = new MfaLoginGateDecision();
        decision.activate(new HashMap<>());
        assertTrue("an absent loginGate.gateBasicAuth must read as ON (SEC-285 fails secure)",
                decision.isBasicAuthGateEnabled());
    }

    @Test
    public void basicAuthGate_isOnWithNullPropertiesOrAGarbageValue() {
        MfaLoginGateDecision decision = new MfaLoginGateDecision();
        decision.activate(null);
        assertTrue("no properties at all must read as ON", decision.isBasicAuthGateEnabled());

        Map<String, Object> props = new HashMap<>();
        props.put(MfaLoginGateDecision.CONFIG_GATE_BASIC_AUTH, "yes-please");
        decision.activate(props);
        assertTrue("an unparseable value must read as ON, never silently disarm the gate",
                decision.isBasicAuthGateEnabled());
    }

    @Test
    public void basicAuthGate_isOffOnlyWhenExplicitlySetFalse() {
        MfaLoginGateDecision decision = new MfaLoginGateDecision();
        Map<String, Object> props = new HashMap<>();
        props.put(MfaLoginGateDecision.CONFIG_GATE_BASIC_AUTH, "false");
        decision.activate(props);
        assertFalse("an explicit false is the operator's opt-out and must be honoured",
                decision.isBasicAuthGateEnabled());

        props.put(MfaLoginGateDecision.CONFIG_GATE_BASIC_AUTH, "FALSE");
        decision.activate(props);
        assertFalse("the opt-out is matched case-insensitively, like every other flag on this PID",
                decision.isBasicAuthGateEnabled());
    }

    @Test
    public void basicAuthGate_isHotReloadedBothWays() {
        // @Modified re-runs activate(): an operator disarming the key in the .cfg must take effect
        // without a restart - this is the documented way out when an integration breaks - and
        // re-arming it must not need one either.
        MfaLoginGateDecision decision = new MfaLoginGateDecision();
        Map<String, Object> disarmed = new HashMap<>();
        disarmed.put(MfaLoginGateDecision.CONFIG_GATE_BASIC_AUTH, "false");
        decision.activate(disarmed);
        assertFalse(decision.isBasicAuthGateEnabled());

        Map<String, Object> rearmed = new HashMap<>();
        rearmed.put(MfaLoginGateDecision.CONFIG_GATE_BASIC_AUTH, "true");
        decision.activate(rearmed);
        assertTrue("re-arming the key must take effect live", decision.isBasicAuthGateEnabled());

        // Dropping the key entirely returns to the secure default rather than keeping the last
        // value: a configuration that no longer mentions the key must not stay disarmed.
        decision.activate(disarmed);
        assertFalse(decision.isBasicAuthGateEnabled());
        decision.activate(new HashMap<>());
        assertTrue("removing the key must fall back to ON, not to the previous reading",
                decision.isBasicAuthGateEnabled());
    }

    @Test
    public void basicAuthGate_isIndependentOfTheHardGateSwitch() {
        // The two switches are orthogonal: loginGate.enabled tunes the servlet filter's GET
        // handling on /cms/login, gateBasicAuth decides whether the valve covers the header shape.
        MfaLoginGateDecision decision = new MfaLoginGateDecision();
        Map<String, Object> props = new HashMap<>();
        props.put(MfaLoginGateDecision.CONFIG_GATE_ENABLED, "false");
        props.put(MfaLoginGateDecision.CONFIG_GATE_BASIC_AUTH, "true");
        decision.activate(props);
        assertFalse(decision.isHardGateEnabled());
        assertTrue("the Basic-auth gate must not depend on the hard gate", decision.isBasicAuthGateEnabled());

        props.put(MfaLoginGateDecision.CONFIG_GATE_ENABLED, "true");
        props.put(MfaLoginGateDecision.CONFIG_GATE_BASIC_AUTH, "false");
        decision.activate(props);
        assertTrue(decision.isHardGateEnabled());
        assertFalse("the hard gate must not imply the Basic-auth gate", decision.isBasicAuthGateEnabled());
    }

    // --- Failing closed behind Tomcat's RemoteIpValve (GHSA-4v3g-mcmj-83fp) -------------------
    //
    // Tomcat's RemoteIpValve overwrites getRemoteAddr() IN PLACE from X-Forwarded-For and does NOT
    // preserve the pre-rewrite address anywhere this code can recover afterwards (verified against
    // the shipped Tomcat 9 build: it captures getRemoteAddr() into its own access-log attributes
    // only AFTER the rewrite, so those read back the same spoofed value). The only reliable signal
    // is the org.apache.tomcat.request.forwarded attribute the valve sets whenever it performed
    // that rewrite - so resolveClientIp must fail CLOSED (null / never whitelisted) rather than
    // trust a getRemoteAddr() it cannot verify.

    @Test
    public void resolveClientIp_returnsNullWhenAddressWasRewrittenFromForwardedHeader() {
        // Simulates RemoteIpValve having rewritten getRemoteAddr() to the attacker's forged,
        // whitelisted X-Forwarded-For value and flagged the rewrite via its own attribute.
        HttpServletRequest request = requestWithForwardedRewrite("203.0.113.9");
        assertNull("a rewritten address must never be trusted as the verified socket peer",
                resolveClientIp(request, false));
    }

    @Test
    public void resolveClientIp_usesRemoteAddrWhenNotFlaggedAsForwarded() {
        // No RemoteIpValve in the chain (attribute unset): getRemoteAddr() IS the raw peer.
        HttpServletRequest request = requestWith(null, "198.51.100.23");
        assertEquals("198.51.100.23", resolveClientIp(request, false));
    }

    @Test
    public void isClientWhitelisted_defeatsRemoteIpValveSpoofing() {
        // Arrange: whitelist a back-office IP; RemoteIpValve trusted the immediate peer (e.g. the
        // Docker gateway) and rewrote getRemoteAddr() to the attacker's forged, whitelisted value.
        MfaLoginGateDecision decision = decisionWith("totp");
        Map<String, Object> props = new HashMap<>();
        props.put("enforcedFactors", "totp");
        props.put(MfaLoginGateDecision.CONFIG_GATE_WHITELIST, "203.0.113.9");
        props.put(MfaLoginGateDecision.CONFIG_TRUST_FORWARDED_FOR, "false");
        decision.activate(props);
        HttpServletRequest spoofedRequest = requestWithForwardedRewrite("203.0.113.9");

        // Act
        boolean whitelisted = decision.isClientWhitelisted(spoofedRequest);

        // Assert: a rewritten address must fail closed, not be trusted as a whitelist match.
        assertFalse("must not be fooled by RemoteIpValve rewriting getRemoteAddr() from a forged "
                + "X-Forwarded-For header", whitelisted);
    }

    /**
     * A request as seen by application code AFTER Tomcat's {@code RemoteIpValve} has rewritten
     * {@code getRemoteAddr()} to {@code rewrittenRemoteAddr} (taken from {@code X-Forwarded-For})
     * and set {@code org.apache.tomcat.request.forwarded=true} to flag that it did so.
     */
    private static HttpServletRequest requestWithForwardedRewrite(String rewrittenRemoteAddr) {
        return (HttpServletRequest) Proxy.newProxyInstance(
                MfaLoginGateDecisionTest.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "getRemoteAddr":
                            return rewrittenRemoteAddr;
                        case "getAttribute":
                            return "org.apache.tomcat.request.forwarded".equals(args[0]) ? Boolean.TRUE : null;
                        case "getRequestURI":
                            return "/cms/login";
                        case "getContextPath":
                            return "";
                        default:
                            return null;
                    }
                });
    }

    /** An HTTP request exposing an X-Forwarded-For header and a socket (remote) address. */
    private static HttpServletRequest requestWith(String xForwardedFor, String remoteAddr) {
        return (HttpServletRequest) Proxy.newProxyInstance(
                MfaLoginGateDecisionTest.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "getHeader":
                            return "X-Forwarded-For".equals(args[0]) ? xForwardedFor : null;
                        case "getRemoteAddr":
                            return remoteAddr;
                        case "getRequestURI":
                            return "/cms/login";
                        case "getContextPath":
                            return "";
                        default:
                            return null;
                    }
                });
    }

    /** A bare GET /cms/login with no site context and a non-whitelisted socket address. */
    static HttpServletRequest loginRequest() {
        return (HttpServletRequest) Proxy.newProxyInstance(
                MfaLoginGateDecisionTest.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "getRequestURI":
                            return "/cms/login";
                        case "getContextPath":
                            return "";
                        case "getRemoteAddr":
                            return "198.51.100.23";
                        default:
                            return null;
                    }
                });
    }

    static MfaLoginGateDecision decisionWith(String enforcedFactors) {
        return decisionWith(enforcedFactors, null);
    }

    static MfaLoginGateDecision decisionWith(String enforcedFactors, String globalLoginUrl) {
        MfaLoginGateDecision decision = new MfaLoginGateDecision();
        decision.setGlobalPolicy(policyEnforcing(enforcedFactors));
        MfaLoginLogoutProvider urls = new MfaLoginLogoutProvider();
        Map<String, Object> urlProps = new HashMap<>();
        if (globalLoginUrl != null) {
            urlProps.put(MfaLoginLogoutProvider.CONFIG_LOGIN_URL, globalLoginUrl);
        }
        urls.activate(urlProps);
        decision.setLoginLogoutProvider(urls);
        return decision;
    }

    private static MfaGlobalPolicy policyEnforcing(String enforcedFactors) {
        MfaGlobalPolicy policy = new MfaGlobalPolicy();
        policy.activate(enforcedFactorsProperties(enforcedFactors));
        return policy;
    }

    private static Map<String, Object> enforcedFactorsProperties(String enforcedFactors) {
        Map<String, Object> props = new HashMap<>();
        props.put("enforcedFactors", enforcedFactors);
        return props;
    }
}
