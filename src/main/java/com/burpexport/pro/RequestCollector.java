package com.burpexport.pro;

import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.logging.Logging;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Captures ALL HTTP requests made from ANY Burp tool (Proxy, Repeater, Scanner, etc.)
 * Stores unique requests (by method + path + param names) for export.
 * This catches Repeater requests that don't appear in Proxy History or Site Map.
 */
public class RequestCollector implements HttpHandler {

    private final Logging logging;

    // Thread-safe storage: dedup key → HttpRequestResponse
    private final ConcurrentHashMap<String, HttpRequestResponse> collected = new ConcurrentHashMap<>();

    public RequestCollector(Logging logging) {
        this.logging = logging;
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
        // Don't modify, just observe
        return RequestToBeSentAction.continueWith(request);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
        try {
            HttpRequest request = response.initiatingRequest();
            if (request == null) return ResponseReceivedAction.continueWith(response);

            String method = request.method();
            String path = request.path();
            String url = request.url();

            // Build dedup key
            TreeSet<String> paramNames = new TreeSet<>();
            try {
                for (var p : request.parameters()) {
                    if (p.type() != burp.api.montoya.http.message.params.HttpParameterType.COOKIE) {
                        paramNames.add(p.name());
                    }
                }
            } catch (Exception e) { /* no params */ }

            String key = method + " " + path + " " + String.join(",", paramNames);

            // Store if new
            if (!collected.containsKey(key)) {
                collected.put(key, HttpRequestResponse.httpRequestResponse(request, response));
            }
        } catch (Exception e) {
            // silently ignore — don't break Burp
        }

        return ResponseReceivedAction.continueWith(response);
    }

    /**
     * Get all collected unique requests.
     */
    public List<HttpRequestResponse> getCollected() {
        return new ArrayList<>(collected.values());
    }

    /**
     * Get count of collected unique requests.
     */
    public int size() {
        return collected.size();
    }

    /**
     * Clear collected requests.
     */
    public void clear() {
        collected.clear();
    }
}
