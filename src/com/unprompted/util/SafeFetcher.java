package com.unprompted.util;

import com.unprompted.exception.ContentExtractionException;
import com.unprompted.exception.InvalidInputException;
import com.unprompted.exception.SourceUnavailableException;
import com.unprompted.exception.UnpromptedException;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.net.InetSocketAddress;
import java.net.Socket;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.BufferedInputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;

/**
 * Downloads web pages that a <i>user</i> chose (Distill) or that a news story links to
 * (cover images), safely.
 *
 * <p>Because the server fetches addresses it was given, it must not be tricked into reading
 * this computer or the local network. So every address — and every redirect — is checked:
 * only http(s), never localhost or a private IP. At most 3 redirects are followed, the
 * download stops after a size limit, and every request has a timeout.</p>
 *
 * <p>Used by {@code DistillService} (whole articles) and {@code PageMetaService} (just the
 * page header, for og:image and og:description).</p>
 */
public final class SafeFetcher {

    public static final int MAX_REDIRECTS = 3;

    private static final java.util.concurrent.ScheduledThreadPoolExecutor DEADLINES =
            new java.util.concurrent.ScheduledThreadPoolExecutor(1, task -> {
                Thread thread = new Thread(task, "page-fetch-deadline");
                thread.setDaemon(true);
                return thread;
            });
    static {
        DEADLINES.setRemoveOnCancelPolicy(true);
    }
    private SafeFetcher() {
    }

    /** The result of a download: final address (after redirects), status, type and the (capped) body. */
    public static class FetchedPage {
        private final URI url;
        private final int status;
        private final String contentType;
        private final byte[] body;

        FetchedPage(URI url, int status, String contentType, byte[] body) {
            this.url = url;
            this.status = status;
            this.contentType = contentType;
            this.body = body;
        }

        public URI getUrl() {
            return url;
        }

        public int getStatus() {
            return status;
        }

        /** Lower-case Content-Type header, or "" if the server didn't send one. */
        public String getContentType() {
            return contentType;
        }

        /** True when the server says this is HTML (or doesn't say what it is). */
        public boolean looksLikeHtml() {
            return contentType.isEmpty() || contentType.contains("html");
        }

        /** The body as text, using the page's declared character set (UTF-8 if none). */
        public String getText() {
            return new String(body, pickCharset(contentType, body));
        }
    }

    /**
     * GETs a page, following up to 3 redirects and checking that each address is safe.
     * The body is only downloaded for successful HTML answers, and at most maxBytes of it.
     *
     * @return the page; check {@link FetchedPage#getStatus()} and {@link FetchedPage#looksLikeHtml()}
     * @throws InvalidInputException      if an address (or a redirect) is unsafe
     * @throws SourceUnavailableException if the site can't be reached or is too slow
     * @throws ContentExtractionException if it redirects too often or to a broken address
     */
    @SuppressWarnings("try") // The deadline must also close a socket blocked in a read.
    public static FetchedPage fetch(URI start, Duration timeout, int maxBytes) throws UnpromptedException {
        URI current = parseUrl(start.toString());
        for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
            InetSocketAddress endpoint = resolvePublicEndpoint(current);
            try (Socket socket = new Socket(java.net.Proxy.NO_PROXY)) {
                long millis = Math.max(1, timeout.toMillis());
                var deadline = DEADLINES.schedule(() -> {
                    try { socket.close(); } catch (IOException ignored) { }
                }, millis, java.util.concurrent.TimeUnit.MILLISECONDS);
                try {
                    socket.connect(endpoint, (int) Math.min(Integer.MAX_VALUE, millis));
                    try (Socket transport = secureIfNeeded(socket, current, endpoint.getPort())) {
                        String target = current.getRawPath();
                        if (target.isEmpty()) target = "/";
                        if (current.getRawQuery() != null) target += "?" + current.getRawQuery();
                        // HTTP/1.0 requests a close-delimited response and avoids chunk framing.
                        String request = "GET " + target + " HTTP/1.0\r\nHost: " + current.getRawAuthority()
                                + "\r\nUser-Agent: " + Http.USER_AGENT + "\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n";
                        transport.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
                        InputStream in = new BufferedInputStream(transport.getInputStream());
                        java.net.http.HttpHeaders headers;
                        int status;
                        int[] budget = {65536};
                        do {
                            String line = readLine(in, budget);
                            if (!line.matches("HTTP/1\\.[01] [1-5][0-9]{2}( .*)?")) throw new IOException("Invalid HTTP status");
                            status = Integer.parseInt(line.substring(9, 12));
                            var values = new java.util.TreeMap<String, java.util.List<String>>(String.CASE_INSENSITIVE_ORDER);
                            while (!(line = readLine(in, budget)).isEmpty()) {
                                int colon = line.indexOf(':');
                                if (colon < 1) throw new IOException("Invalid HTTP header");
                                values.computeIfAbsent(line.substring(0, colon), k -> new java.util.ArrayList<>())
                                        .add(line.substring(colon + 1).trim());
                            }
                            headers = java.net.http.HttpHeaders.of(values, (k, v) -> true);
                        } while (status < 200 && status != 101);
                        String location = headers.firstValue("Location").orElse(null);
                        if (status >= 300 && status < 400 && location != null) {
                            current = parseUrl(current.resolve(new URI(location.replace(" ", "%20"))).toASCIIString());
                            continue;
                        }
                        String type = headers.firstValue("Content-Type").orElse("").toLowerCase(Locale.ROOT);
                        FetchedPage empty = new FetchedPage(current, status, type, new byte[0]);
                        if (status < 200 || status >= 300 || !empty.looksLikeHtml()) return empty;
                        if (headers.firstValue("Transfer-Encoding").isPresent()) throw new IOException("Unexpected transfer coding");
                        if ("gzip".equalsIgnoreCase(headers.firstValue("Content-Encoding").orElse(""))) in = new GZIPInputStream(in);
                        return new FetchedPage(current, status, type, in.readNBytes(maxBytes));
                    }
                } finally {
                    deadline.cancel(false);
                }
            } catch (IOException | IllegalArgumentException | URISyntaxException ex) {
                throw new SourceUnavailableException("The page download failed.", "Check the link and try again.", ex);
            }
        }
        throw new ContentExtractionException("That link redirected too many times.",
                "Open it in your browser and copy the final address.");
    }


    /**
     * Makes sure a URL is safe for the server to fetch.
     *
     * @throws InvalidInputException if it isn't http(s), or it points at a local/private address
     */
    public static URI checkUrl(String rawUrl) throws InvalidInputException {
        URI uri = parseUrl(rawUrl);
        resolvePublicEndpoint(uri);
        return uri;
    }

    private static URI parseUrl(String rawUrl) throws InvalidInputException {
        if (Text.isBlank(rawUrl)) {
            throw new InvalidInputException("Paste a link to distill.", "For example https://docs.python.org/3/tutorial/");
        }
        URI uri;
        try {
            uri = new URI(rawUrl.trim());
        } catch (URISyntaxException ex) {
            throw new InvalidInputException("That doesn't look like a web address.",
                    "Copy the full link from your browser's address bar, starting with https://");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            throw new InvalidInputException("Only http:// and https:// links can be distilled.",
                    "Copy the full link from your browser's address bar, starting with https://");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new InvalidInputException("That link has no website name in it.", "Check the link and try again.");
        }
        String lowerHost = host.toLowerCase(Locale.ROOT);
        if (lowerHost.equals("localhost") || lowerHost.endsWith(".localhost") || lowerHost.endsWith(".local")
                || lowerHost.endsWith(".internal")) {
            throw new InvalidInputException("Links to this computer or a private network can't be distilled.",
                    "Use a public web page instead.");
        }
        if (uri.getRawUserInfo() != null || uri.getPort() > 65535 || host.contains("%")) {
            throw new InvalidInputException("Invalid website address.", "Use a public web page instead.");
        }
        return URI.create(uri.toASCIIString());
    }

    private static InetSocketAddress resolvePublicEndpoint(URI uri) throws InvalidInputException {
        int port = uri.getPort() >= 0 ? uri.getPort() : ("https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80);
        try {
            return validatedEndpoint(InetAddress.getAllByName(uri.getHost()), port);
        } catch (UnknownHostException ex) {
            throw new InvalidInputException("We couldn't find that website.", "Check the spelling of the link.");
        }
    }

    static InetSocketAddress validatedEndpoint(InetAddress[] answers, int port) throws InvalidInputException {
        for (InetAddress answer : answers) {
            if (isPrivateAddress(answer)) {
                throw new InvalidInputException("Links to this computer or a private network can't be distilled.",
                        "Use a public web page instead.");
            }
        }
        // Construct from the vetted address object. The socket never resolves the name again.
        return new InetSocketAddress(answers[0], port);
    }
    /** True for loopback (127.x), private (10.x, 172.16–31.x, 192.168.x), link-local (169.254.x) and similar. */
    public static boolean isPrivateAddress(InetAddress address) {
        if (address.isLoopbackAddress() || address.isAnyLocalAddress() || address.isLinkLocalAddress()
                || address.isSiteLocalAddress() || address.isMulticastAddress()) {
            return true;
        }
        byte[] b = address.getAddress();
        if (address instanceof Inet4Address) {
            int first = b[0] & 0xff;
            int second = b[1] & 0xff;
            return first == 0                                   // "this network"
                    || (first == 100 && second >= 64 && second <= 127) // carrier-grade NAT
                    || (first == 192 && second == 0 && (b[2] & 0xff) == 0)
                    || (first == 198 && (second == 18 || second == 19)) // benchmarking
                    || first >= 240;                            // reserved + broadcast
        }
        if (address instanceof Inet6Address) {
            if ((b[0] & 0xfe) == 0xfc) {
                return true; // fc00::/7 unique-local addresses
            }
            if ((b[0] & 0xff) == 0xfe && (b[1] & 0xc0) == 0x80) {
                return true; // fe80::/10 link-local (also caught by isLinkLocalAddress above)
            }
            // Some IPv6 addresses carry an IPv4 address inside them. Pull it out and check it too,
            // otherwise "::127.0.0.1" or "64:ff9b::a00:1" (= 10.0.0.1) would slip through.
            byte[] embedded = embeddedIpv4(b);
            if (embedded != null) {
                try {
                    return isPrivateAddress(InetAddress.getByAddress(embedded));
                } catch (UnknownHostException ex) {
                    return true; // can't happen for 4 bytes; refuse to be safe
                }
            }
        }
        return false;
    }

    /**
     * Returns the IPv4 address hidden inside an IPv6 address, or null if there is none:
     * IPv4-compatible ::a.b.c.d, NAT64 64:ff9b::a.b.c.d, and 6to4 2002:aabb:ccdd::.
     * (IPv4-mapped ::ffff:a.b.c.d is already turned into an Inet4Address by Java.)
     */
    private static byte[] embeddedIpv4(byte[] b) {
        boolean firstTwelveZero = true;
        for (int i = 0; i < 12; i++) {
            if (b[i] != 0) {
                firstTwelveZero = false;
            }
        }
        if (firstTwelveZero) {
            // "::" and "::1" are already caught above (any-local / loopback).
            return new byte[] {b[12], b[13], b[14], b[15]};
        }
        boolean nat64 = (b[0] & 0xff) == 0x00 && (b[1] & 0xff) == 0x64 && (b[2] & 0xff) == 0xff && (b[3] & 0xff) == 0x9b;
        for (int i = 4; i < 12 && nat64; i++) {
            if (b[i] != 0) {
                nat64 = false;
            }
        }
        if (nat64) {
            return new byte[] {b[12], b[13], b[14], b[15]};
        }
        if ((b[0] & 0xff) == 0x20 && (b[1] & 0xff) == 0x02) { // 6to4: 2002:AABB:CCDD::/48
            return new byte[] {b[2], b[3], b[4], b[5]};
        }
        return null;
    }

    private static Socket secureIfNeeded(Socket socket, URI uri, int port) throws IOException {
        if (!"https".equalsIgnoreCase(uri.getScheme())) return socket;
        SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
        SSLSocket tls = (SSLSocket) factory.createSocket(socket, uri.getHost(), port, true);
        SSLParameters parameters = tls.getSSLParameters();
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        tls.setSSLParameters(parameters);
        tls.startHandshake();
        return tls;
    }

    private static String readLine(InputStream in, int[] budget) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        while (--budget[0] >= 0) {
            int next = in.read();
            if (next == -1) throw new IOException("Incomplete HTTP headers");
            if (next == '\n') return line.toString(StandardCharsets.ISO_8859_1).replaceFirst("\\r$", "");
            line.write(next);
        }
        throw new IOException("HTTP headers too large");
    }
    /** "application/pdf" → "a PDF", "image/png" → "an image", ... for friendly error messages. */
    public static String describeType(String contentType) {
        if (contentType.contains("pdf")) {
            return "a PDF";
        }
        if (contentType.startsWith("image/")) {
            return "an image";
        }
        if (contentType.startsWith("video/") || contentType.startsWith("audio/")) {
            return "a video or audio file";
        }
        if (contentType.contains("json") || contentType.contains("xml")) {
            return "data (" + contentType.split(";")[0].trim() + ")";
        }
        if (contentType.startsWith("text/plain")) {
            return "a plain text file";
        }
        return "a file (" + contentType.split(";")[0].trim() + ")";
    }

    /** Uses the charset from the Content-Type header or a &lt;meta charset&gt; tag; UTF-8 otherwise. */
    static Charset pickCharset(String contentType, byte[] bytes) {
        String declared = null;
        // "text/html; charset=utf-8" → "utf-8"
        Matcher header = Pattern.compile("charset=([\\w.:-]+)").matcher(contentType);
        if (header.find()) {
            declared = header.group(1);
        } else {
            String head = new String(bytes, 0, Math.min(bytes.length, 4096), StandardCharsets.ISO_8859_1);
            // <meta charset="utf-8"> or <meta http-equiv=... content="text/html; charset=utf-8">
            Matcher meta = Pattern.compile("(?i)<meta[^>]+charset=[\"']?([\\w.:-]+)").matcher(head);
            if (meta.find()) {
                declared = meta.group(1);
            }
        }
        try {
            if (declared != null && Charset.isSupported(declared)) {
                return Charset.forName(declared);
            }
        } catch (IllegalArgumentException ignored) {
            // an unknown or badly spelled charset name: fall back to UTF-8
        }
        return StandardCharsets.UTF_8;
    }

}
