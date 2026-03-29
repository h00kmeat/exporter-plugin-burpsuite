# BurpExport Pro

Burp Suite extension for exporting HTTP requests from all Burp tools into structured JSON/XML format.

## Features

- Collects requests from **all sources**: Site Map, Proxy History, Repeater, Scanner, Intruder
- Deduplication by method + path + parameter names
- Selective export by host with a convenient tab UI
- Export formats: JSON, XML
- Extracts auth type, parameters, cookies, request/response headers
- Response metrics: body length, word/line count, simhash fingerprint (near-duplicate detection)
- Includes response body for text-based content types (HTML, JSON, XML, JS, CSS)

## Build

```bash
./gradlew jar
```

Output: `build/libs/burpexport-pro-1.0.0.jar`

## Install

1. Build the JAR or grab it from [Releases](../../releases)
2. Burp Suite → Extensions → Add → select the JAR
3. Open the **BurpExport Pro** tab

## Usage

1. Browse the target app through Burp (proxy, repeater, etc.)
2. Click **Refresh Hosts** — discovered hosts appear in the table
3. Select/deselect hosts, choose format (JSON/XML)
4. Click **Export Selected Hosts** and save the file

## Requirements

- Java 17+
- Burp Suite (Montoya API)

## Export Format

```json
{
  "version": "1.0",
  "format": "burpexport",
  "targets": [
    {
      "base_url": "https://example.com",
      "endpoints": [
        {
          "method": "POST",
          "path": "/api/login",
          "status_code": 200,
          "auth_type": "none",
          "parameters": [...]
        }
      ]
    }
  ]
}
```

## License

MIT
