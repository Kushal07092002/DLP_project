/**
 * Node-based tests for Chrome Extension client-side detection & file pre-scanner.
 * Covers password exclusion, offline backend fallback, and file rejection rules.
 *
 * Run: node --test backend/tests/extension_behavior.test.js
 */

"use strict";

const assert = require("node:assert/strict");
const { describe, it } = require("node:test");
const detection = require("../../extension/scripts/detection.js");
const fileScanner = require("../../extension/scripts/fileScanner.js");

describe("Chrome Extension Client-Side Detection", () => {
  it("excludes password and hidden inputs from inspection", () => {
    const fakeForm = {
      querySelectorAll() {
        return [
          {
            tagName: "INPUT",
            disabled: false,
            value: "SuperSecretPassword!123",
            getAttribute: (k) => (k === "type" ? "password" : ""),
          },
          {
            tagName: "INPUT",
            disabled: false,
            value: "csrf-token-value",
            getAttribute: (k) => (k === "type" ? "hidden" : ""),
          },
          {
            tagName: "TEXTAREA",
            disabled: false,
            value: "Reach me at demo@example.com",
            getAttribute: () => "",
          },
        ];
      },
    };
    const res = detection.extractFormTextFields(fakeForm);
    assert.equal(res.fieldCount, 1);
    assert.ok(!res.combinedText.includes("SuperSecretPassword"));
    assert.ok(!res.combinedText.includes("csrf-token"));
    assert.ok(res.combinedText.includes("demo@example.com"));
  });

  it("runs fail-safe offline fallback when backend is unavailable", () => {
    const res = detection.runOfflineScan("Confidential card 4532 0151 1283 0366");
    assert.equal(res.offline_fallback, true);
    assert.equal(res.action, "BLOCK");
    assert.ok(res.risk_score >= 50);
    assert.ok(res.explanation.toLowerCase().includes("offline"));
    assert.ok(!JSON.stringify(res).includes("4532"));
  });

  it("rejects unsupported and oversized files client-side before upload", async () => {
    const badExt = await fileScanner.prepareFileForScan({ name: "script.sh", size: 120 });
    assert.equal(badExt.mode, "rejected");
    assert.equal(badExt.code, "UNSUPPORTED_FORMAT");

    const empty = await fileScanner.prepareFileForScan({ name: "blank.txt", size: 0 });
    assert.equal(empty.mode, "rejected");
    assert.equal(empty.code, "EMPTY_FILE");

    const huge = await fileScanner.prepareFileForScan({
      name: "dump.pdf",
      size: 6 * 1024 * 1024,
    });
    assert.equal(huge.mode, "rejected");
    assert.equal(huge.code, "FILE_TOO_LARGE");
  });

  it("normalizes Text nodes inside contenteditable editors", () => {
    const parentDiv = { tagName: "DIV", isContentEditable: true };
    const textNode = { nodeType: 3, parentElement: parentDiv };
    assert.equal(detection.normalizeElement(textNode), parentDiv);
    assert.equal(detection.isSupportedField(textNode), true);
  });

  it("identifies password and secret fields via isPasswordOrSecretField", () => {
    const pwInput = {
      tagName: "INPUT",
      getAttribute: (k) => (k === "type" ? "password" : ""),
    };
    const cvvInput = {
      tagName: "INPUT",
      name: "card_cvv",
      getAttribute: (k) => (k === "type" ? "text" : ""),
    };
    const chatBox = { tagName: "DIV", isContentEditable: true };
    const textarea = { tagName: "TEXTAREA", disabled: false };

    assert.equal(detection.isPasswordOrSecretField(pwInput), true);
    assert.equal(detection.isPasswordOrSecretField(cvvInput), true);
    assert.equal(detection.isPasswordOrSecretField(chatBox), false);
    assert.equal(detection.isPasswordOrSecretField(textarea), false);
  });

  it("detects admin-configured custom confidential keywords in offline scan", () => {
    const res = detection.runOfflineScan("Do not leak Project Phoenix notes", [
      "project phoenix",
    ]);
    assert.equal(res.detections.length, 1);
    assert.equal(res.detections[0].detection_type, "confidential_keyword");
    assert.equal(res.action, "WARN");
  });

  it("ignores passwords and API keys while detecting private IP URLs without leaking raw IP", () => {
    const credsOnly = "Password : SyntheticPass!99\nAPI_KEY=sk-123456789012345678901234";
    assert.equal(detection.runOfflineScan(credsOnly).detections.length, 0);

    const sample = "Url: http://192.168.10.25:8080/portal/\nUsername: demo";
    const res = detection.runOfflineScan(sample);
    const types = res.detections.map((d) => d.detection_type);
    assert.deepEqual(types, ["internal_endpoint"]);
    assert.equal(res.risk_score, 25);
    assert.equal(res.action, "WARN");
    assert.ok(!JSON.stringify(res).includes("192.168.10.25"));
  });
});
