package com.burpexport.pro;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

/**
 * BurpExport Pro — Burp Suite extension.
 * Collects requests from ALL Burp tools (including Repeater)
 * and provides a tab UI for selective export to BurpExport Pro format.
 */
public class BurpExportPro implements BurpExtension {

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("BurpExport Pro");
        api.logging().logToOutput("BurpExport Pro v1.2.0 loading...");

        // Register HTTP handler to capture ALL requests (including Repeater)
        RequestCollector collector = new RequestCollector(api.logging());
        api.http().registerHttpHandler(collector);
        api.logging().logToOutput("Request collector active — capturing requests from all tools");

        // Register the main tab
        ExportTab exportTab = new ExportTab(api, collector);
        api.userInterface().registerSuiteTab("BurpExport Pro", exportTab.getPanel());

        api.logging().logToOutput("BurpExport Pro ready. Open the 'BurpExport Pro' tab to export.");
    }
}
