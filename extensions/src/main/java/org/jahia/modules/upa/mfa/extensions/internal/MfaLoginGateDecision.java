package org.jahia.modules.upa.mfa.extensions.internal;

import org.apache.commons.lang3.StringUtils;
import org.jahia.modules.upa.mfa.extensions.MfaGlobalPolicy;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Modified;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.servlet.http.HttpServletRequest;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;

/**
 * The shared, request-time decision logic that gates a password login while ANY MFA factor
 * enforces enrollment. It is consulted by BOTH access points that apply the gate:
 * <ul>
 *   <li>{@link MfaLoginGateAuthValve} - a Jahia authentication valve registered at the HEAD of the
 *       authentication pipeline, which is the only place that can block a {@code /cms/login}
 *       <b>POST</b> before a session is established (the servlet filter runs too late for POST -
 *       see that class). The valve also covers a password carried in an {@code Authorization: Basic}
 *       header, unless the operator disarms {@code loginGate.gateBasicAuth} - that shape reaches
 *       every endpoint, so closing it is on by default but can be opted out of;</li>
 *   <li>{@link MfaLoginGateFilter} - the servlet filter that remains as defense-in-depth on
 *       {@code /cms/login}, mainly effective for GET requests with no credentials to authenticate.</li>
 * </ul>
 * <p>
 * The MFA challenge runs in UPA's GraphQL {@code initiate} flow (used by the factor login UI) -
 * but {@code /cms/login} authenticates through Jahia's classic username/password valve and never
 * consults MFA factors. On a site that <i>enforces</i> enrollment, that endpoint is therefore a
 * complete second-factor bypass. The gating contract:
 * <ul>
 *   <li>nothing is gated while the global enforcement policy ({@link MfaGlobalPolicy}) lists no
 *       factors;</li>
 *   <li>once enforcement IS active, every request is gated. Enforcement is platform-wide: the
 *       sign-in flow asks for an enforced factor on every site, and {@code /cms/login}
 *       authenticates GLOBALLY (the session it hands out is valid on every site);</li>
 *   <li>gated requests are exempt when the client IP matches the configured whitelist, so
 *       operators keep an emergency/back-office door (e.g. their VPN range).</li>
 * </ul>
 * <p>
 * The decision reads the global policy alone. It takes nothing from the request, so no parameter
 * of an unauthenticated request can change it, and it needs no per-site configuration.
 * <p>
 * The client IP is taken from the FIRST entry of the {@code X-Forwarded-For} header when present
 * (the original client, by convention), falling back to the raw socket peer address - but ONLY
 * when {@code loginGate.trustForwardedFor} is {@code true} (NOT the default; see SEC-135).
 * <b>Trust caveat:</b> {@code X-Forwarded-For} is client-spoofable - only trust it behind a
 * reverse proxy that overwrites (or sanitizes) the header, otherwise an attacker can impersonate
 * a whitelisted IP with a single forged header. Set {@code loginGate.trustForwardedFor=false} to
 * always use the raw socket peer address instead.
 * <p>
 * <b>{@code request.getRemoteAddr()} is NOT reliable for this even when {@code false}
 * (GHSA-4v3g-mcmj-83fp):</b> the Jahia EE image ships Tomcat's {@code RemoteIpValve} enabled by
 * default, and when the immediate TCP peer falls in its (permissive-by-default) {@code
 * internalProxies} range that valve overwrites {@code getRemoteAddr()} with the
 * {@code X-Forwarded-For} value BEFORE this code ever runs - making the "safe" fallback just as
 * spoofable as trusting the header directly. Unlike some reverse-proxy integrations, Tomcat's
 * {@code RemoteIpValve} does NOT preserve the pre-rewrite address anywhere accessible afterwards
 * (verified against the shipped Tomcat 9 build: it captures {@code getRemoteAddr()} into its
 * access-log attributes only AFTER the rewrite, so those read back the same spoofed value) - so
 * this code cannot recover a trustworthy raw peer once that valve has run. Instead
 * {@link #resolveClientIp} detects the rewrite itself via the {@code
 * org.apache.tomcat.request.forwarded} request attribute the valve sets whenever it resolved the
 * address from a header, and - with {@code trustForwardedFor=false} - refuses to treat that
 * address as a verified socket peer for the whitelist, failing CLOSED (not whitelisted) rather
 * than trusting a value it cannot verify. See {@link #wasAddressRewrittenFromForwardedHeader}.
 * <p>
 * Configuration (PID {@code org.jahia.modules.mfa.extensions}, hot-reloaded via {@code @Modified}):
 * <ul>
 *   <li>{@code loginGate.enabled} - the explicit HARD gate switch (consumed by the servlet filter
 *       to choose between redirect-or-403 and the automatic mode), default {@code false}. Note the
 *       valve blocks a gated password login regardless of this switch: the POST bypass must always
 *       be closed when a factor is enforced.</li>
 *   <li>{@code loginGate.ipWhitelist} - comma-separated IPv4/IPv6 addresses or CIDR blocks
 *       (e.g. {@code 203.0.113.7, 10.0.0.0/8, 2001:db8::/32}).</li>
 *   <li>{@code loginGate.trustForwardedFor} - whether to read the client IP from the
 *       {@code X-Forwarded-For} header, default {@code false} (spoof-proof socket address; SEC-135).
 *       Only enable behind a reverse proxy that overwrites the header.</li>
 *   <li>{@code loginGate.gateBasicAuth} - whether the valve also gates a password presented in an
 *       {@code Authorization: Basic} header, default {@code true} (SEC-285). Unlike the
 *       {@code /cms/login} form shape this reaches EVERY endpoint (the provisioning API, GraphQL,
 *       the tools, WebDAV), so it refuses every Basic-auth integration platform-wide while
 *       enforcement is active - set it to {@code false} to opt out while migrating those callers to
 *       personal API tokens; see {@link #isBasicAuthGateEnabled()}.</li>
 * </ul>
 */
@Component(service = MfaLoginGateDecision.class, immediate = true,
        configurationPid = "org.jahia.modules.mfa.extensions")
public class MfaLoginGateDecision {

    private static final Logger logger = LoggerFactory.getLogger(MfaLoginGateDecision.class);

    static final String CONFIG_GATE_ENABLED = "loginGate.enabled";
    static final String CONFIG_GATE_WHITELIST = "loginGate.ipWhitelist";
    static final String CONFIG_TRUST_FORWARDED_FOR = "loginGate.trustForwardedFor";
    static final String CONFIG_GATE_BASIC_AUTH = "loginGate.gateBasicAuth";

    private static final String HEADER_X_FORWARDED_FOR = "X-Forwarded-For";
    /**
     * Request attribute Tomcat's {@code org.apache.catalina.valves.RemoteIpValve} sets to
     * {@code Boolean.TRUE} whenever it resolved {@code getRemoteAddr()} from the (attacker-facing)
     * {@code X-Forwarded-For}/{@code proxiesHeader} pair - i.e. exactly when {@code
     * getRemoteAddr()} is no longer a verified socket peer address (GHSA-4v3g-mcmj-83fp). The
     * valve does not expose the pre-rewrite address anywhere afterwards, so this flag - not a
     * recovered "true" address - is what {@link #resolveClientIp} relies on to fail closed.
     * Referenced by name (not a Tomcat API constant) to avoid a compile dependency on Tomcat.
     */
    private static final String ATTR_TOMCAT_REQUEST_FORWARDED = "org.apache.tomcat.request.forwarded";

    private static final Pattern IPV4_PATTERN = Pattern.compile("\\d{1,3}(\\.\\d{1,3}){3}");
    /** IPv6 literal (possibly v4-mapped). The ':' requirement rules out hostnames - labels cannot contain it. */
    private static final Pattern IPV6_PATTERN = Pattern.compile("[0-9a-fA-F:.]*:[0-9a-fA-F:.]*");

    private final AtomicBoolean gateEnabled = new AtomicBoolean(false);
    /**
     * Trust the {@code X-Forwarded-For} header for the client IP. Default {@code false}: the header is
     * client-spoofable, so the whitelist would otherwise be bypassable with a single forged header
     * (SEC-135). Only enable behind a reverse proxy that overwrites {@code X-Forwarded-For}.
     */
    private final AtomicBoolean trustForwardedFor = new AtomicBoolean(false);
    /**
     * Gate a password presented in an {@code Authorization: Basic} header. Default {@code true}
     * (SEC-285): that shape authenticates on a password alone exactly like the {@code /cms/login}
     * form parameters, so leaving it open while a factor is enforced is the same bypass, merely
     * on a wider surface. That width is the cost, not a reason to leave it open - it is what every
     * non-interactive client uses on EVERY endpoint, so this refuses Basic-auth callers to the
     * provisioning API, GraphQL, the tools and WebDAV as soon as a factor is enforced. Those
     * callers move to a personal API token; an operator who cannot migrate one yet opts out - see
     * {@link #isBasicAuthGateEnabled()}.
     */
    private final AtomicBoolean gateBasicAuth = new AtomicBoolean(true);
    private final AtomicReference<List<String>> whitelist = new AtomicReference<>(Collections.emptyList());

    /** The global enforcement policy (same bundle, same configuration PID). */
    private MfaGlobalPolicy globalPolicy;

    /** Resolves the configured login URL (per-site -> global). */
    private MfaLoginLogoutProvider loginLogoutProvider;

    @Reference
    public void setGlobalPolicy(MfaGlobalPolicy globalPolicy) {
        this.globalPolicy = globalPolicy;
    }

    @Reference
    public void setLoginLogoutProvider(MfaLoginLogoutProvider loginLogoutProvider) {
        this.loginLogoutProvider = loginLogoutProvider;
    }

    @Activate
    @Modified
    public void activate(Map<String, Object> properties) {
        boolean enabled = parseFlag(properties, CONFIG_GATE_ENABLED);
        List<String> entries = parseWhitelist(properties == null ? null : properties.get(CONFIG_GATE_WHITELIST));
        boolean trustXff = parseFlag(properties, CONFIG_TRUST_FORWARDED_FOR);
        boolean basicAuth = parseFlagDefaultingToTrue(properties, CONFIG_GATE_BASIC_AUTH);
        gateEnabled.set(enabled);
        whitelist.set(entries);
        trustForwardedFor.set(trustXff);
        gateBasicAuth.set(basicAuth);
        logger.info("MFA /cms/login gate {} ({} whitelist entr{})",
                enabled ? "ENABLED" : "disabled", entries.size(), entries.size() == 1 ? "y" : "ies");
        if (!entries.isEmpty() && trustXff) {
            logger.info("MFA /cms/login gate: a whitelist is set and {} is true - the client IP is taken "
                    + "from X-Forwarded-For, which is client-spoofable. Only keep this enabled behind a "
                    + "reverse proxy that overwrites the header, or set {}=false.",
                    CONFIG_TRUST_FORWARDED_FOR, CONFIG_TRUST_FORWARDED_FOR);
        }
        if (basicAuth) {
            logger.info("MFA gate: {} is on (the default) - while a factor is enforced, EVERY request "
                    + "carrying an Authorization: Basic header is refused with 403, on every endpoint "
                    + "(provisioning API, GraphQL, tools, WebDAV), not just /cms/login, because that header "
                    + "authenticates on a password alone. Non-interactive clients must use a personal API "
                    + "token. Keep a working way back in: behind a reverse proxy (or Tomcat's RemoteIpValve) "
                    + "{} only matches when {} is also true, otherwise the whitelist fails closed and the "
                    + "only way to change this key is editing the .cfg file on disk.",
                    CONFIG_GATE_BASIC_AUTH, CONFIG_GATE_WHITELIST, CONFIG_TRUST_FORWARDED_FOR);
        } else {
            logger.warn("MFA gate: {} is FALSE - a password presented in an Authorization: Basic header "
                    + "authenticates WITHOUT a second factor, on every endpoint, even while enforcement is "
                    + "armed (SEC-285). This is an explicit opt-out of an MFA control and is meant to be a "
                    + "temporary one: migrate the integrations that need it to personal API tokens, then "
                    + "remove the key from PID org.jahia.modules.mfa.extensions.", CONFIG_GATE_BASIC_AUTH);
        }
    }

    /**
     * Read a boolean key, defaulting to {@code false} when absent or unparseable - the safe default
     * for the switches on this PID that WIDEN what the gate trusts, or how hard it bites outside the
     * bypass itself ({@code loginGate.enabled}, {@code loginGate.trustForwardedFor} (SEC-135)): for
     * those, "not configured" must never mean "on".
     *
     * @see #parseFlagDefaultingToTrue(Map, String) for the one key whose safe default is the other way
     */
    private static boolean parseFlag(Map<String, Object> properties, String key) {
        if (properties == null) {
            return false;
        }
        Object raw = properties.get(key);
        return raw != null && Boolean.parseBoolean(String.valueOf(raw));
    }

    /**
     * Read a boolean key, defaulting to {@code true} when absent or unparseable. Used for
     * {@code loginGate.gateBasicAuth} alone, and the asymmetry with {@link #parseFlag} is the whole
     * point: that key does not widen a trust boundary, it CLOSES an authentication bypass (SEC-285),
     * so every reading the operator did not explicitly make must land on the closed side. A gate
     * that disarms itself because a value was absent, blank or misspelled
     * ({@code loginGate.gateBasicAuth=fasle}) is not a gate - and unlike a bad whitelist entry,
     * nothing about the resulting posture is visible until someone exploits it.
     * <p>
     * Only a value that reads exactly as {@code false} (case-insensitively, trimmed) disarms it:
     * lenient in the safe direction, strict in the unsafe one. Note this is NOT
     * {@code !Boolean.parseBoolean(raw)}, which would answer "disarm" for every typo.
     */
    private static boolean parseFlagDefaultingToTrue(Map<String, Object> properties, String key) {
        if (properties == null) {
            return true;
        }
        Object raw = properties.get(key);
        if (raw == null || StringUtils.isBlank(String.valueOf(raw))) {
            return true;
        }
        return !"false".equalsIgnoreCase(String.valueOf(raw).trim());
    }

    /**
     * Parse the comma-separated whitelist, dropping (and logging) syntactically invalid entries.
     * Public so the administration mutation can validate submitted values (the class itself is
     * internal/unexported).
     */
    public static List<String> parseWhitelist(Object raw) {
        if (raw == null || StringUtils.isBlank(raw.toString())) {
            return Collections.emptyList();
        }
        List<String> entries = new ArrayList<>();
        for (String part : raw.toString().split(",")) {
            String entry = part.trim();
            if (entry.isEmpty()) {
                continue;
            }
            if (isValidWhitelistEntry(entry)) {
                entries.add(entry);
            } else {
                logger.warn("Ignoring invalid {} entry: '{}' (expected an IPv4/IPv6 address or CIDR block)",
                        CONFIG_GATE_WHITELIST, entry);
            }
        }
        return Collections.unmodifiableList(entries);
    }

    /** Whether the explicit HARD gate switch ({@code loginGate.enabled}) is on. */
    public boolean isHardGateEnabled() {
        return gateEnabled.get();
    }

    /**
     * Whether a password presented in an {@code Authorization: Basic} header is gated
     * ({@code loginGate.gateBasicAuth}, default {@code true} - SEC-285).
     * <p>
     * On by default because it is the same bypass as the {@code /cms/login} POST block: that header
     * authenticates on a password alone and never consults a factor, so while enforcement is armed
     * anyone holding a stolen password owns the account through {@code curl -u}. A control that has
     * to be discovered and switched on protects only the deployments that read the release note.
     * <p>
     * It is nonetheless the one key here that CAN be turned off, which the other half of the fix -
     * the {@code /cms/login} form block - cannot, and that asymmetry is deliberate. The form shape
     * is bounded to one interactive endpoint whose blocked callers have a login page to follow; the
     * header shape is bounded by nothing - it is the credential every script, integration and CI job
     * uses, on every endpoint - so with a factor enforced it 403s the whole machine-facing
     * surface at once. The emergency door does not always answer either: behind Tomcat's
     * {@code RemoteIpValve} (shipped enabled on the Jahia EE image) the whitelist fails CLOSED with
     * {@code trustForwardedFor=false} (GHSA-4v3g-mcmj-83fp), so an operator with an unmigrated
     * integration can end up unable to reach the API that would disarm it. The opt-out is that
     * operator's route, and it is meant to be temporary: the destination is a personal API token,
     * which {@code TokenAuthValve} authenticates ahead of this gate.
     */
    public boolean isBasicAuthGateEnabled() {
        return gateBasicAuth.get();
    }

    /**
     * Whether password-only logins are gated: true exactly when the global enforcement policy lists
     * a factor. Enforcement is platform-wide, so the answer is the same for every request and every
     * site.
     */
    public boolean isGated() {
        return globalPolicy.isEnforcementActive();
    }

    /** Whether the request's client IP matches the configured whitelist (the emergency door). */
    public boolean isClientWhitelisted(HttpServletRequest request) {
        String clientIp = resolveClientIp(request, trustForwardedFor.get());
        return isWhitelisted(clientIp, whitelist.get());
    }

    /**
     * The configured MFA login URL to redirect a blocked request to (per-site -> global, resolved by
     * {@link MfaLoginLogoutProvider} with the {@code redirect=} return-to-target already appended),
     * or {@code null} when none is configured or when the configured URL is {@code /cms/login}
     * itself - in which case redirecting there would loop and the caller should fall back to a 403.
     */
    public String resolveDistinctLoginUrl(HttpServletRequest request) {
        String configuredLogin = loginLogoutProvider.getLoginUrl(request);
        if (configuredLogin == null || isCmsLogin(configuredLogin, request.getContextPath())) {
            return null;
        }
        return configuredLogin;
    }

    /**
     * Whether the operator deliberately configured {@code /cms/login} itself as the (per-site or
     * global) login URL. The automatic mode uses this to tell "keep the default screen" apart from
     * "no login URL configured at all" - {@link #resolveDistinctLoginUrl} returns {@code null} for
     * both, but only the former should pass through to the password-only screen.
     */
    public boolean isCmsLoginConfigured(HttpServletRequest request) {
        String configuredLogin = loginLogoutProvider.getLoginUrl(request);
        return isCmsLogin(configuredLogin, request.getContextPath());
    }

    /**
     * The client IP for whitelist matching. When {@code trustForwardedFor} is {@code true}, the
     * FIRST {@code X-Forwarded-For} entry is used when the header is present (the original client,
     * by convention - later entries are proxies), otherwise the socket peer address. When
     * {@code false} (the default), the header is ALWAYS ignored - but
     * {@link HttpServletRequest#getRemoteAddr()} is trusted as the socket peer ONLY when nothing
     * upstream (e.g. Tomcat's {@code RemoteIpValve}) has already rewritten it from a header; when it
     * has, {@code null} is returned so the whitelist match fails CLOSED rather than trusting a value
     * this code cannot verify (GHSA-4v3g-mcmj-83fp) - see {@link #wasAddressRewrittenFromForwardedHeader}.
     */
    static String resolveClientIp(HttpServletRequest request, boolean trustForwardedFor) {
        if (trustForwardedFor) {
            String forwarded = request.getHeader(HEADER_X_FORWARDED_FOR);
            if (StringUtils.isNotBlank(forwarded)) {
                return forwarded.split(",")[0].trim();
            }
            return request.getRemoteAddr();
        }
        if (wasAddressRewrittenFromForwardedHeader(request)) {
            return null;
        }
        return request.getRemoteAddr();
    }

    /**
     * Whether a container-level valve already rewrote {@link HttpServletRequest#getRemoteAddr()}
     * from a forwarding header before this code ran - the case Tomcat's {@code RemoteIpValve}
     * flags via {@link #ATTR_TOMCAT_REQUEST_FORWARDED} (set on the Jahia EE image by default,
     * with a permissive-by-default trusted-proxy range; GHSA-4v3g-mcmj-83fp). When this is
     * {@code true}, {@code getRemoteAddr()} is exactly as attacker-controlled as the header itself
     * would be - and, unlike some reverse-proxy integrations, the valve does not preserve the
     * pre-rewrite address anywhere this code can recover it afterwards, so there is no "true" raw
     * peer left to fall back to. Failing closed (never whitelisted) is therefore the only safe
     * response when {@code trustForwardedFor} is {@code false}.
     */
    private static boolean wasAddressRewrittenFromForwardedHeader(HttpServletRequest request) {
        return Boolean.TRUE.equals(request.getAttribute(ATTR_TOMCAT_REQUEST_FORWARDED));
    }

    /** Whether the client IP matches any whitelist entry (exact address or CIDR block). */
    static boolean isWhitelisted(String clientIp, List<String> entries) {
        if (entries.isEmpty() || !isIpLiteral(clientIp)) {
            // Never DNS-resolve the (attacker-controlled) header value: a hostname-looking
            // X-Forwarded-For must simply not match.
            return false;
        }
        byte[] client = parseAddress(clientIp);
        if (client == null) {
            return false;
        }
        for (String entry : entries) {
            if (entryMatches(client, entry)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isValidWhitelistEntry(String entry) {
        String address = entry;
        int slash = entry.indexOf('/');
        if (slash >= 0) {
            address = entry.substring(0, slash);
            String prefix = entry.substring(slash + 1);
            byte[] raw = isIpLiteral(address) ? parseAddress(address) : null;
            if (raw == null) {
                return false;
            }
            try {
                int bits = Integer.parseInt(prefix);
                return bits >= 0 && bits <= raw.length * 8;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return isIpLiteral(address) && parseAddress(address) != null;
    }

    private static boolean entryMatches(byte[] client, String entry) {
        int slash = entry.indexOf('/');
        String address = slash >= 0 ? entry.substring(0, slash) : entry;
        byte[] base = parseAddress(address);
        if (base == null || base.length != client.length) {
            return false; // mixed v4/v6 never match
        }
        int prefixBits = slash >= 0 ? Integer.parseInt(entry.substring(slash + 1)) : base.length * 8;
        return prefixMatches(client, base, prefixBits);
    }

    private static boolean prefixMatches(byte[] client, byte[] base, int prefixBits) {
        int fullBytes = prefixBits / 8;
        for (int i = 0; i < fullBytes; i++) {
            if (client[i] != base[i]) {
                return false;
            }
        }
        int remainder = prefixBits % 8;
        if (remainder == 0) {
            return true;
        }
        int mask = 0xFF << (8 - remainder);
        return (client[fullBytes] & mask) == (base[fullBytes] & mask);
    }

    /**
     * True only for strings that are syntactically IP literals - {@link InetAddress#getByName}
     * would DNS-resolve a hostname, which must never happen for attacker-controlled input.
     * IPv4 octets are range-checked too: {@code 192.168.1.256} is NOT a literal and would
     * otherwise fall through to a DNS lookup. Strings containing {@code ':'} can never be
     * hostnames (the character is illegal in DNS labels), so the IPv6 branch is safe as-is.
     */
    static boolean isIpLiteral(String value) {
        if (StringUtils.isBlank(value)) {
            return false;
        }
        if (IPV4_PATTERN.matcher(value).matches()) {
            for (String octet : value.split("\\.")) {
                if (Integer.parseInt(octet) > 255) {
                    return false;
                }
            }
            return true;
        }
        return IPV6_PATTERN.matcher(value).matches();
    }

    /** Parse an IP literal to raw bytes, or {@code null} when malformed. */
    private static byte[] parseAddress(String literal) {
        try {
            return InetAddress.getByName(literal).getAddress();
        } catch (UnknownHostException | IllegalArgumentException e) {
            return null;
        }
    }

    /** Whether the configured login URL is {@code /cms/login} itself - the operator's explicit choice. */
    static boolean isCmsLogin(String url, String contextPath) {
        if (url == null) {
            return false;
        }
        String path = StringUtils.substringBefore(url, "?");
        if (StringUtils.isNotEmpty(contextPath) && path.startsWith(contextPath)) {
            path = path.substring(contextPath.length());
        }
        return path.equals("/cms/login");
    }
}
