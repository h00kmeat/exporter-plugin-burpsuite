package com.burpexport.pro;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.logging.Logging;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

/**
 * Exports Site Map items to BurpExport Pro JSON or XML format.
 */
public class SiteMapExporter {

    // ═══════════════════════════════════════════════════════
    // JSON Export
    // ═══════════════════════════════════════════════════════

    public static String exportJson(List<HttpRequestResponse> items, MontoyaApi api,
                                     ExportTab.ExportOptions opts) {
        Logging logging = api.logging();
        Map<String, List<Map<String, Object>>> targetMap = new LinkedHashMap<>();
        int processed = 0, skipped = 0;

        for (HttpRequestResponse item : items) {
            try {
                Map<String, Object> endpoint = extractEndpoint(item, opts);
                if (endpoint == null) { skipped++; continue; }

                String baseUrl = (String) endpoint.remove("_baseUrl");
                targetMap.computeIfAbsent(baseUrl, k -> new ArrayList<>()).add(endpoint);
                processed++;
            } catch (Exception e) {
                skipped++;
            }
        }

        // Deduplicate
        if (opts.deduplicate) {
            targetMap.replaceAll((base, eps) -> {
                Set<String> seen = new HashSet<>();
                List<Map<String, Object>> unique = new ArrayList<>();
                for (Map<String, Object> ep : eps) {
                    if (seen.add(ep.get("method") + " " + ep.get("path"))) unique.add(ep);
                }
                return unique;
            });
        }

        // Build output
        Map<String, Object> output = new LinkedHashMap<>();
        output.put("version", "1.0");
        output.put("format", "burpexport");
        output.put("exported_at", ZonedDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME));
        output.put("burp_version", api.burpSuite().version().toString());
        output.put("items_total", items.size());
        output.put("items_exported", processed);
        output.put("items_skipped", skipped);

        List<Map<String, Object>> targets = new ArrayList<>();
        for (Map.Entry<String, List<Map<String, Object>>> entry : targetMap.entrySet()) {
            Map<String, Object> target = new LinkedHashMap<>();
            target.put("base_url", entry.getKey());
            target.put("endpoint_count", entry.getValue().size());
            target.put("endpoints", entry.getValue());
            targets.add(target);
        }
        output.put("targets", targets);

        logging.logToOutput(String.format("JSON export: %d targets, %d endpoints (%d skipped)",
            targets.size(), processed, skipped));

        return new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create().toJson(output);
    }

    // ═══════════════════════════════════════════════════════
    // XML Export
    // ═══════════════════════════════════════════════════════

    public static String exportXml(List<HttpRequestResponse> items, MontoyaApi api,
                                    ExportTab.ExportOptions opts) {
        Logging logging = api.logging();
        Map<String, List<Map<String, Object>>> targetMap = new LinkedHashMap<>();
        int processed = 0, skipped = 0;

        for (HttpRequestResponse item : items) {
            try {
                Map<String, Object> endpoint = extractEndpoint(item, opts);
                if (endpoint == null) { skipped++; continue; }
                String baseUrl = (String) endpoint.remove("_baseUrl");
                targetMap.computeIfAbsent(baseUrl, k -> new ArrayList<>()).add(endpoint);
                processed++;
            } catch (Exception e) {
                skipped++;
            }
        }

        if (opts.deduplicate) {
            targetMap.replaceAll((base, eps) -> {
                Set<String> seen = new HashSet<>();
                List<Map<String, Object>> unique = new ArrayList<>();
                for (Map<String, Object> ep : eps) {
                    if (seen.add(ep.get("method") + " " + ep.get("path"))) unique.add(ep);
                }
                return unique;
            });
        }

        StringBuilder xml = new StringBuilder();
        xml.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        xml.append("<burpexport version=\"1.0\" exported_at=\"")
           .append(ZonedDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))
           .append("\" burp_version=\"").append(escapeXml(api.burpSuite().version().toString()))
           .append("\">\n");

        for (Map.Entry<String, List<Map<String, Object>>> entry : targetMap.entrySet()) {
            xml.append("  <target base_url=\"").append(escapeXml(entry.getKey())).append("\">\n");
            for (Map<String, Object> ep : entry.getValue()) {
                xml.append("    <endpoint");
                xml.append(" method=\"").append(escapeXml(str(ep, "method"))).append("\"");
                xml.append(" url=\"").append(escapeXml(str(ep, "url"))).append("\"");
                xml.append(" path=\"").append(escapeXml(str(ep, "path"))).append("\"");
                if (ep.get("status_code") != null)
                    xml.append(" status=\"").append(ep.get("status_code")).append("\"");
                if (ep.get("content_type") != null)
                    xml.append(" content_type=\"").append(escapeXml(str(ep, "content_type"))).append("\"");
                xml.append(" auth_type=\"").append(escapeXml(str(ep, "auth_type"))).append("\"");
                xml.append(">\n");

                // Parameters
                @SuppressWarnings("unchecked")
                List<Map<String, String>> params = (List<Map<String, String>>) ep.get("parameters");
                if (params != null) {
                    for (Map<String, String> p : params) {
                        xml.append("      <param name=\"").append(escapeXml(p.get("name")))
                           .append("\" location=\"").append(escapeXml(p.get("location")))
                           .append("\" value=\"").append(escapeXml(p.getOrDefault("value", "")))
                           .append("\"/>\n");
                    }
                }

                xml.append("    </endpoint>\n");
            }
            xml.append("  </target>\n");
        }
        xml.append("</burpexport>\n");

        logging.logToOutput(String.format("XML export: %d targets, %d endpoints (%d skipped)",
            targetMap.size(), processed, skipped));

        return xml.toString();
    }

    // ═══════════════════════════════════════════════════════
    // Shared extraction
    // ═══════════════════════════════════════════════════════

    private static Map<String, Object> extractEndpoint(HttpRequestResponse item,
                                                        ExportTab.ExportOptions opts) {
        HttpRequest request = item.request();
        if (request == null) return null;

        String url = request.url();
        String method = request.method();
        String path = request.path();

        String baseUrl = extractBaseUrl(url);
        if (baseUrl == null) return null;

        if (opts.skipStatic && isStaticResource(path)) return null;

        Map<String, Object> ep = new LinkedHashMap<>();
        ep.put("_baseUrl", baseUrl); // internal, removed before output
        ep.put("url", url);
        ep.put("method", method);
        ep.put("path", path);

        // Response + metrics for smart filtering
        HttpResponse response = item.response();
        if (response != null) {
            ep.put("status_code", response.statusCode());
            ep.put("content_type", getHeader(response.headers(), "Content-Type"));

            // ─── Response metrics (for baseline/soft-404 detection) ───
            String bodyStr = response.bodyToString();
            int bodyLen = response.body() != null ? response.body().length() : 0;
            int wordCount = 0;
            int lineCount = 0;
            String title = "";
            long simhash = 0;

            if (bodyStr != null && !bodyStr.isEmpty()) {
                // Word count
                wordCount = bodyStr.split("\\s+").length;
                // Line count
                lineCount = bodyStr.split("\n").length;
                // Extract <title>
                java.util.regex.Matcher titleMatcher = java.util.regex.Pattern
                    .compile("<title[^>]*>([^<]*)</title>", java.util.regex.Pattern.CASE_INSENSITIVE)
                    .matcher(bodyStr.length() > 50000 ? bodyStr.substring(0, 50000) : bodyStr);
                if (titleMatcher.find()) {
                    title = titleMatcher.group(1).trim();
                }
                // Simhash (64-bit fingerprint for near-duplicate detection)
                simhash = computeSimhash(bodyStr);
            }

            Map<String, Object> metrics = new LinkedHashMap<>();
            metrics.put("length", bodyLen);
            metrics.put("words", wordCount);
            metrics.put("lines", lineCount);
            if (!title.isEmpty()) metrics.put("title", title);
            metrics.put("simhash", Long.toHexString(simhash));
            ep.put("response_metrics", metrics);

            // ─── Response body (text-based only, capped at 1MB) ──────
            String ct = getHeader(response.headers(), "Content-Type");
            if (ct != null && bodyStr != null && bodyLen <= 1024 * 1024) {
                String ctLower = ct.toLowerCase();
                if (ctLower.contains("json") || ctLower.contains("html") ||
                    ctLower.contains("xml") || ctLower.contains("text/") ||
                    ctLower.contains("javascript") || ctLower.contains("css")) {
                    ep.put("response_body", bodyStr);
                }
            }

            // ─── Response headers ─────────────────────────────────────
            if (opts.includeHeaders) {
                Map<String, String> respHeaders = new LinkedHashMap<>();
                for (HttpHeader h : response.headers()) {
                    if (isRelevantResponseHeader(h.name().toLowerCase())) {
                        respHeaders.put(h.name(), h.value());
                    }
                }
                if (!respHeaders.isEmpty()) ep.put("response_headers", respHeaders);
            }
        }

        // Request headers
        if (opts.includeHeaders) {
            Map<String, String> reqHeaders = new LinkedHashMap<>();
            for (HttpHeader h : request.headers()) {
                if (isRelevantRequestHeader(h.name().toLowerCase())) {
                    reqHeaders.put(h.name(), h.value());
                }
            }
            if (!reqHeaders.isEmpty()) ep.put("request_headers", reqHeaders);
        }

        // Auth
        String authType = detectAuthType(request.headers());
        ep.put("auth_required", !"none".equals(authType));
        ep.put("auth_type", authType);

        // Parameters
        if (opts.includeParams) {
            List<Map<String, String>> params = new ArrayList<>();
            try {
                for (HttpParameter p : request.parameters()) {
                    if (p.type() == HttpParameterType.COOKIE && !opts.includeCookies) continue;
                    Map<String, String> param = new LinkedHashMap<>();
                    param.put("name", p.name());
                    param.put("location", mapParamType(p.type()));
                    param.put("value", truncate(p.value(), 200));
                    params.add(param);
                }
            } catch (Exception e) { /* some requests have no params */ }
            if (!params.isEmpty()) ep.put("parameters", params);
        }

        // Cookies (separate from params for clarity)
        if (opts.includeCookies) {
            List<Map<String, String>> cookies = new ArrayList<>();
            try {
                for (HttpParameter p : request.parameters()) {
                    if (p.type() == HttpParameterType.COOKIE) {
                        Map<String, String> c = new LinkedHashMap<>();
                        c.put("name", p.name());
                        c.put("value", truncate(p.value(), 50));
                        cookies.add(c);
                    }
                }
            } catch (Exception e) { /* ignore */ }
            if (!cookies.isEmpty()) ep.put("cookies", cookies);
        }

        return ep;
    }

    // ═══════════════════════════════════════════════════════
    // Helpers
    // ═══════════════════════════════════════════════════════

    private static String extractBaseUrl(String url) {
        try {
            java.net.URL parsed = new java.net.URL(url);
            String port = (parsed.getPort() != -1 && parsed.getPort() != parsed.getDefaultPort())
                ? ":" + parsed.getPort() : "";
            return parsed.getProtocol() + "://" + parsed.getHost() + port;
        } catch (Exception e) { return null; }
    }

    private static boolean isStaticResource(String path) {
        if (path == null) return false;
        return path.toLowerCase().matches(".*\\.(css|js|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot|map|webp|avif|mp4|mp3|pdf)$");
    }

    private static boolean isRelevantResponseHeader(String name) {
        return name.startsWith("x-") || name.startsWith("content-") || name.equals("server") ||
               name.equals("set-cookie") || name.equals("strict-transport-security") ||
               name.equals("access-control-allow-origin") || name.equals("location") ||
               name.equals("www-authenticate");
    }

    private static boolean isRelevantRequestHeader(String name) {
        return name.equals("authorization") || name.equals("content-type") ||
               name.equals("x-csrf-token") || name.equals("x-xsrf-token") ||
               name.equals("x-api-key") || name.equals("x-requested-with") ||
               name.equals("origin") || name.equals("referer");
    }

    private static String detectAuthType(List<HttpHeader> headers) {
        for (HttpHeader h : headers) {
            if (h.name().equalsIgnoreCase("Authorization")) {
                String v = h.value().toLowerCase();
                if (v.startsWith("bearer ")) return "bearer";
                if (v.startsWith("basic ")) return "basic";
                if (v.startsWith("digest ")) return "digest";
                return "custom";
            }
            if (h.name().equalsIgnoreCase("X-API-Key")) return "api_key";
        }
        for (HttpHeader h : headers) {
            if (h.name().equalsIgnoreCase("Cookie")) {
                String v = h.value().toLowerCase();
                if (v.contains("session") || v.contains("token") || v.contains("auth") || v.contains("jwt"))
                    return "cookie";
            }
        }
        return "none";
    }

    private static String getHeader(List<HttpHeader> headers, String name) {
        for (HttpHeader h : headers)
            if (h.name().equalsIgnoreCase(name)) return h.value();
        return null;
    }

    private static String mapParamType(HttpParameterType type) {
        switch (type) {
            case URL: return "query";
            case BODY: return "body";
            case COOKIE: return "cookie";
            default: return "unknown";
        }
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() > max ? s.substring(0, max) + "..." : s;
    }

    private static String str(Map<String, Object> map, String key) {
        Object v = map.get(key);
        return v != null ? v.toString() : "";
    }

    private static String escapeXml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&apos;");
    }

    /**
     * Compute Simhash (Charikar's) — 64-bit fingerprint for near-duplicate detection.
     * Used by feroxbuster (hamming distance ≤ 3 = same page).
     * We use 3-gram shingles from the text.
     */
    private static long computeSimhash(String text) {
        if (text == null || text.isEmpty()) return 0;

        // Strip HTML tags for content-only comparison
        String clean = text.replaceAll("<[^>]+>", " ").replaceAll("\\s+", " ").trim().toLowerCase();
        if (clean.length() < 3) return 0;

        int[] vector = new int[64];

        // Generate 3-gram shingles and accumulate hash bits
        for (int i = 0; i <= clean.length() - 3; i++) {
            String shingle = clean.substring(i, i + 3);
            long hash = fnv1a64(shingle);
            for (int bit = 0; bit < 64; bit++) {
                if (((hash >> bit) & 1) == 1) {
                    vector[bit]++;
                } else {
                    vector[bit]--;
                }
            }
        }

        // Build fingerprint
        long fingerprint = 0;
        for (int bit = 0; bit < 64; bit++) {
            if (vector[bit] > 0) {
                fingerprint |= (1L << bit);
            }
        }
        return fingerprint;
    }

    /**
     * FNV-1a 64-bit hash — fast, good distribution for short strings.
     */
    private static long fnv1a64(String s) {
        long hash = 0xcbf29ce484222325L;
        for (int i = 0; i < s.length(); i++) {
            hash ^= s.charAt(i);
            hash *= 0x100000001b3L;
        }
        return hash;
    }
}
