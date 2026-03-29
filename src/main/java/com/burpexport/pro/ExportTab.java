package com.burpexport.pro;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.logging.Logging;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.border.TitledBorder;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.io.File;
import java.net.URL;
import java.nio.file.Files;
import java.util.*;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Main UI tab for BurpExport Pro export.
 * Shows discovered hosts with checkboxes, endpoint counts,
 * and export options (JSON/XML, with/without static resources).
 */
public class ExportTab {

    private final MontoyaApi api;
    private final Logging logging;
    private final RequestCollector collector;
    private final JPanel mainPanel;

    // Host table model
    private final HostTableModel hostTableModel;
    private final JTable hostTable;

    // Stats labels
    private final JLabel statusLabel;
    private final JLabel statsLabel;

    // Options
    private final JComboBox<String> formatCombo;

    public ExportTab(MontoyaApi api, RequestCollector collector) {
        this.api = api;
        this.logging = api.logging();
        this.collector = collector;
        this.hostTableModel = new HostTableModel();

        // ═══════════════════════════════════════════════════
        // Main layout
        // ═══════════════════════════════════════════════════
        mainPanel = new JPanel(new BorderLayout(0, 10));
        mainPanel.setBorder(new EmptyBorder(15, 15, 15, 15));

        // ─── Top: Refresh button + status ───────────────
        JPanel topPanel = new JPanel(new BorderLayout(10, 0));

        JButton refreshButton = new JButton("Refresh Hosts");
        refreshButton.setFont(refreshButton.getFont().deriveFont(Font.BOLD, 13f));
        refreshButton.addActionListener(this::onRefresh);

        JButton selectAllButton = new JButton("Select All");
        selectAllButton.addActionListener(e -> hostTableModel.setAllSelected(true));

        JButton deselectAllButton = new JButton("Deselect All");
        deselectAllButton.addActionListener(e -> hostTableModel.setAllSelected(false));

        JPanel buttonRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 0));
        buttonRow.add(refreshButton);
        buttonRow.add(selectAllButton);
        buttonRow.add(deselectAllButton);

        statusLabel = new JLabel("Click 'Refresh Hosts' to scan Site Map");
        statusLabel.setForeground(Color.GRAY);

        topPanel.add(buttonRow, BorderLayout.WEST);
        topPanel.add(statusLabel, BorderLayout.EAST);

        // ─── Center: Host table ─────────────────────────
        hostTable = new JTable(hostTableModel);
        hostTable.setRowHeight(28);
        hostTable.setFont(hostTable.getFont().deriveFont(13f));
        hostTable.getTableHeader().setFont(hostTable.getFont().deriveFont(Font.BOLD, 12f));
        hostTable.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);

        // Column widths
        hostTable.getColumnModel().getColumn(0).setMaxWidth(50);   // checkbox
        hostTable.getColumnModel().getColumn(0).setMinWidth(50);
        hostTable.getColumnModel().getColumn(2).setMaxWidth(100);  // endpoints
        hostTable.getColumnModel().getColumn(3).setMaxWidth(80);   // protocol

        // Sortable
        TableRowSorter<HostTableModel> sorter = new TableRowSorter<>(hostTableModel);
        hostTable.setRowSorter(sorter);

        JScrollPane tableScroll = new JScrollPane(hostTable);
        tableScroll.setBorder(BorderFactory.createTitledBorder(
            BorderFactory.createLineBorder(Color.DARK_GRAY),
            "Discovered Hosts",
            TitledBorder.LEFT, TitledBorder.TOP));

        // ─── Bottom: Export ──────────────────────────────
        JPanel bottomPanel = new JPanel(new BorderLayout(10, 10));

        JPanel exportPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 5));

        exportPanel.add(new JLabel("Format:"));
        formatCombo = new JComboBox<>(new String[]{"JSON (.json)", "XML (.xml)"});
        exportPanel.add(formatCombo);

        JButton exportButton = new JButton("Export Selected Hosts");
        exportButton.setFont(exportButton.getFont().deriveFont(Font.BOLD, 14f));
        exportButton.setForeground(new Color(0, 150, 80));
        exportButton.addActionListener(this::onExport);
        exportPanel.add(exportButton);

        statsLabel = new JLabel("");
        statsLabel.setForeground(Color.GRAY);
        exportPanel.add(statsLabel);

        bottomPanel.add(exportPanel, BorderLayout.CENTER);

        // ─── Assemble ───────────────────────────────────
        mainPanel.add(topPanel, BorderLayout.NORTH);
        mainPanel.add(tableScroll, BorderLayout.CENTER);
        mainPanel.add(bottomPanel, BorderLayout.SOUTH);
    }

    public JPanel getPanel() {
        return mainPanel;
    }

    // ═══════════════════════════════════════════════════════
    // Actions
    // ═══════════════════════════════════════════════════════

    /**
     * Extract base URL from a full URL string.
     */
    private String extractBase(String urlStr) {
        try {
            URL url = new URL(urlStr);
            String port = (url.getPort() != -1 && url.getPort() != url.getDefaultPort())
                ? ":" + url.getPort() : "";
            return url.getProtocol() + "://" + url.getHost() + port;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Collect all HttpRequestResponse items from all Burp sources.
     * Sources: Site Map → Proxy History → Repeater (if available).
     * Returns deduplicated list (by method + URL).
     */
    private List<HttpRequestResponse> collectAllItems(Set<String> hostFilter) {
        Set<String> seen = new HashSet<>(); // method + path + sorted_param_names
        List<HttpRequestResponse> result = new ArrayList<>();

        // Helper to add item if unique
        java.util.function.Consumer<HttpRequestResponse> addIfNew = item -> {
            try {
                if (item == null || item.request() == null) return;
                String urlStr = item.request().url();
                String base = extractBase(urlStr);
                if (base == null) return;
                if (hostFilter != null && !hostFilter.contains(base)) return;

                String method = item.request().method();
                String path = item.request().path();

                // Build dedup key: method + path + sorted param names
                TreeSet<String> paramNames = new TreeSet<>();
                try {
                    for (var p : item.request().parameters()) {
                        if (p.type() != HttpParameterType.COOKIE) {
                            paramNames.add(p.name());
                        }
                    }
                } catch (Exception ex) { /* no params */ }

                String dedupKey = method + " " + path + " " + String.join(",", paramNames);
                if (seen.add(dedupKey)) {
                    result.add(item);
                }
            } catch (Exception ex) { /* skip */ }
        };

        // 1. Site Map (primary source)
        try {
            for (HttpRequestResponse item : api.siteMap().requestResponses()) {
                addIfNew.accept(item);
            }
        } catch (Exception ex) {
            logging.logToOutput("Warning: failed to read Site Map: " + ex.getMessage());
        }

        int afterSiteMap = result.size();

        // 2. Proxy History (additional unique requests)
        try {
            for (var proxyItem : api.proxy().history()) {
                addIfNew.accept(proxyItem.finalRequest() != null
                    ? HttpRequestResponse.httpRequestResponse(proxyItem.finalRequest(), proxyItem.originalResponse())
                    : null);
            }
        } catch (Exception ex) {
            logging.logToOutput("Warning: failed to read Proxy History: " + ex.getMessage());
        }

        int afterProxy = result.size() - afterSiteMap;

        // 3. Request Collector — captures Repeater, Intruder, Scanner, Extensions
        try {
            for (HttpRequestResponse item : collector.getCollected()) {
                addIfNew.accept(item);
            }
        } catch (Exception ex) {
            logging.logToOutput("Warning: failed to read collected requests: " + ex.getMessage());
        }

        int afterCollector = result.size() - afterSiteMap - afterProxy;

        logging.logToOutput(String.format(
            "Collected: %d Site Map + %d Proxy History + %d Repeater/Other = %d total",
            afterSiteMap, afterProxy, afterCollector, result.size()));

        return result;
    }

    private void onRefresh(ActionEvent e) {
        statusLabel.setText("Scanning all sources...");
        statusLabel.setForeground(Color.ORANGE);

        new Thread(() -> {
            try {
                // Collect from all sources (no host filter for discovery)
                List<HttpRequestResponse> allItems = collectAllItems(null);

                // Group by host
                Map<String, HostInfo> hosts = new LinkedHashMap<>();
                for (HttpRequestResponse item : allItems) {
                    try {
                        if (item.request() == null) continue;
                        String base = extractBase(item.request().url());
                        if (base == null) continue;
                        URL url = new URL(item.request().url());

                        HostInfo info = hosts.computeIfAbsent(base,
                            k -> new HostInfo(url.getHost(), base, url.getProtocol()));
                        info.endpointCount++;
                    } catch (Exception ex) { /* skip */ }
                }

                SwingUtilities.invokeLater(() -> {
                    hostTableModel.setHosts(new ArrayList<>(hosts.values()));
                    statusLabel.setText(String.format(
                        "Found %d hosts, %d unique endpoints (Site Map + Proxy + Repeater)",
                        hosts.size(), allItems.size()));
                    statusLabel.setForeground(new Color(0, 150, 80));
                });
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> {
                    statusLabel.setText("Error: " + ex.getMessage());
                    statusLabel.setForeground(Color.RED);
                });
            }
        }).start();
    }

    private void onExport(ActionEvent e) {
        List<HostInfo> selected = hostTableModel.getSelectedHosts();
        if (selected.isEmpty()) {
            JOptionPane.showMessageDialog(mainPanel,
                "Select at least one host to export.",
                "BurpExport Pro", JOptionPane.WARNING_MESSAGE);
            return;
        }

        boolean isJson = formatCombo.getSelectedIndex() == 0;
        String ext = isJson ? ".json" : ".xml";

        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("burp-export" + ext));
        chooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter(
            "BurpExport Pro " + (isJson ? "JSON" : "XML") + " (*" + ext + ")",
            isJson ? "json" : "xml"));

        if (chooser.showSaveDialog(mainPanel) != JFileChooser.APPROVE_OPTION) return;

        File outFile = chooser.getSelectedFile();
        if (!outFile.getName().endsWith(ext)) {
            outFile = new File(outFile.getAbsolutePath() + ext);
        }

        final File finalFile = outFile;
        statusLabel.setText("Exporting...");
        statusLabel.setForeground(Color.ORANGE);

        new Thread(() -> {
            try {
                // Collect from all sources, filtered by selected hosts
                Set<String> selectedBaseUrls = selected.stream()
                    .map(h -> h.baseUrl)
                    .collect(Collectors.toSet());

                List<HttpRequestResponse> filtered = collectAllItems(selectedBaseUrls);

                // Export everything — filtering happens on BurpExport Pro server side
                ExportOptions opts = new ExportOptions(
                    false,  // don't skip static — export all
                    true,   // deduplicate (same method+path+params = one endpoint)
                    true,   // include headers
                    true,   // include params
                    true    // include cookies
                );

                String output;
                if (isJson) {
                    output = SiteMapExporter.exportJson(filtered, api, opts);
                } else {
                    output = SiteMapExporter.exportXml(filtered, api, opts);
                }

                Files.writeString(finalFile.toPath(), output);

                int endpointCount = selected.stream().mapToInt(h -> h.endpointCount).sum();
                SwingUtilities.invokeLater(() -> {
                    statusLabel.setText(String.format("Exported %d hosts, %d items → %s",
                        selected.size(), filtered.size(), finalFile.getName()));
                    statusLabel.setForeground(new Color(0, 150, 80));
                    statsLabel.setText(String.format("File: %s (%.1fKB)",
                        finalFile.getName(), finalFile.length() / 1024.0));

                    JOptionPane.showMessageDialog(mainPanel,
                        String.format("Export complete!\n\n" +
                            "Hosts: %d\n" +
                            "Items processed: %d\n" +
                            "File: %s\n\n" +
                            "Upload this file in BurpExport Pro → Web Scope → Import",
                            selected.size(), filtered.size(), finalFile.getAbsolutePath()),
                        "BurpExport Pro", JOptionPane.INFORMATION_MESSAGE);
                });
            } catch (Exception ex) {
                logging.logToError("Export failed: " + ex.getMessage());
                SwingUtilities.invokeLater(() -> {
                    statusLabel.setText("Export failed: " + ex.getMessage());
                    statusLabel.setForeground(Color.RED);
                });
            }
        }).start();
    }

    // ═══════════════════════════════════════════════════════
    // Host info data class
    // ═══════════════════════════════════════════════════════

    static class HostInfo {
        String host;
        String baseUrl;
        String protocol;
        int endpointCount;
        boolean selected;

        HostInfo(String host, String baseUrl, String protocol) {
            this.host = host;
            this.baseUrl = baseUrl;
            this.protocol = protocol;
            this.endpointCount = 0;
            this.selected = true; // selected by default
        }
    }

    // ═══════════════════════════════════════════════════════
    // Export options
    // ═══════════════════════════════════════════════════════

    static class ExportOptions {
        boolean skipStatic;
        boolean deduplicate;
        boolean includeHeaders;
        boolean includeParams;
        boolean includeCookies;

        ExportOptions(boolean skipStatic, boolean deduplicate,
                      boolean includeHeaders, boolean includeParams, boolean includeCookies) {
            this.skipStatic = skipStatic;
            this.deduplicate = deduplicate;
            this.includeHeaders = includeHeaders;
            this.includeParams = includeParams;
            this.includeCookies = includeCookies;
        }
    }

    // ═══════════════════════════════════════════════════════
    // Table model
    // ═══════════════════════════════════════════════════════

    static class HostTableModel extends AbstractTableModel {
        private final String[] COLUMNS = {"✓", "Host", "Endpoints", "Protocol"};
        private List<HostInfo> hosts = new ArrayList<>();

        void setHosts(List<HostInfo> hosts) {
            this.hosts = hosts;
            fireTableDataChanged();
        }

        List<HostInfo> getSelectedHosts() {
            return hosts.stream().filter(h -> h.selected).collect(Collectors.toList());
        }

        void setAllSelected(boolean selected) {
            hosts.forEach(h -> h.selected = selected);
            fireTableDataChanged();
        }

        @Override
        public int getRowCount() { return hosts.size(); }

        @Override
        public int getColumnCount() { return COLUMNS.length; }

        @Override
        public String getColumnName(int col) { return COLUMNS[col]; }

        @Override
        public Class<?> getColumnClass(int col) {
            return col == 0 ? Boolean.class : col == 2 ? Integer.class : String.class;
        }

        @Override
        public boolean isCellEditable(int row, int col) { return col == 0; }

        @Override
        public Object getValueAt(int row, int col) {
            HostInfo h = hosts.get(row);
            switch (col) {
                case 0: return h.selected;
                case 1: return h.baseUrl;
                case 2: return h.endpointCount;
                case 3: return h.protocol.toUpperCase();
                default: return "";
            }
        }

        @Override
        public void setValueAt(Object val, int row, int col) {
            if (col == 0) {
                hosts.get(row).selected = (Boolean) val;
                fireTableCellUpdated(row, col);
            }
        }
    }
}
