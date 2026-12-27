/**
 * SecureData DLP — Browser File Upload Pre-Scanner
 * ------------------------------------------------
 * What this module does:
 *   Validates files selected via <input type="file"> using the browser File API
 *   and prepares safe payloads for policy evaluation.
 *
 * Why it is required:
 *   - Enforces file size and extension rules before a file leaves the browser.
 *   - Minimizes data transmission: plain text (.txt) and CSV (.csv) files are
 *     read locally as text, so binary blobs are never uploaded unnecessarily.
 *   - Binary document formats (.pdf, .xlsx) are validated client-side first and
 *     sent as base64 to the backend's sandboxed parser (PyMuPDF / OpenPyXL)
 *     only when within allowlist and size limits.
 */

(function (global) {
  "use strict";

  const ALLOWED_EXTENSIONS = new Set(["txt", "csv", "pdf", "xlsx"]);
  const TEXT_EXTENSIONS = new Set(["txt", "csv"]);
  const MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024; // 5 MB

  /**
   * Extract normalized lowercase file extension without leading dot.
   * @param {string} filename
   * @returns {string}
   */
  function getExtension(filename) {
    if (!filename || typeof filename !== "string") return "";
    const parts = filename.split(".");
    if (parts.length < 2) return "";
    return parts.pop().toLowerCase().trim();
  }

  /**
   * Read a File as UTF-8 text via FileReader.
   * @param {File} file
   * @returns {Promise<string>}
   */
  function readAsText(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(typeof reader.result === "string" ? reader.result : "");
      reader.onerror = () => reject(new Error("Unable to read text file locally."));
      reader.readAsText(file, "UTF-8");
    });
  }

  /**
   * Read a File as base64 data (without the data:...;base64, prefix).
   * @param {File} file
   * @returns {Promise<string>}
   */
  function readAsBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const result = typeof reader.result === "string" ? reader.result : "";
        const commaIdx = result.indexOf(",");
        resolve(commaIdx >= 0 ? result.slice(commaIdx + 1) : result);
      };
      reader.onerror = () => reject(new Error("Unable to encode file for DLP inspection."));
      reader.readAsDataURL(file);
    });
  }

  /**
   * Inspect a selected browser File and return a normalized scan descriptor.
   *
   * Possible return modes:
   *   - { mode: "rejected", reason, fileName, fileSize }  -> block locally & log
   *   - { mode: "text", text, fileName, fileSize, fileType } -> scan text endpoint
   *   - { mode: "binary", base64, mimeType, fileName, fileSize, fileType } -> scan file endpoint
   *
   * @param {File} file
   * @returns {Promise<object>}
   */
  async function prepareFileForScan(file) {
    const fileName = file && file.name ? file.name : "unnamed";
    const fileSize = file && typeof file.size === "number" ? file.size : 0;
    const ext = getExtension(fileName);

    if (fileSize === 0) {
      return {
        mode: "rejected",
        code: "EMPTY_FILE",
        fileName,
        fileSize,
        fileType: ext || "unknown",
        reason: `File "${fileName}" is empty (0 bytes) and cannot be scanned.`,
      };
    }

    if (fileSize > MAX_FILE_SIZE_BYTES) {
      return {
        mode: "rejected",
        code: "FILE_TOO_LARGE",
        fileName,
        fileSize,
        fileType: ext || "unknown",
        reason: `File "${fileName}" exceeds the 5 MB DLP scanning limit (${(
          fileSize /
          (1024 * 1024)
        ).toFixed(2)} MB).`,
      };
    }

    if (!ALLOWED_EXTENSIONS.has(ext)) {
      return {
        mode: "rejected",
        code: "UNSUPPORTED_FORMAT",
        fileName,
        fileSize,
        fileType: ext || "unknown",
        reason: `File format ".${ext || "unknown"}" is not supported for DLP inspection. Allowed formats: TXT, CSV, PDF, XLSX.`,
      };
    }

    if (TEXT_EXTENSIONS.has(ext)) {
      const text = await readAsText(file);
      return {
        mode: "text",
        fileName,
        fileSize,
        fileType: ext,
        mimeType: file.type || (ext === "csv" ? "text/csv" : "text/plain"),
        text,
      };
    }

    const base64 = await readAsBase64(file);
    return {
      mode: "binary",
      fileName,
      fileSize,
      fileType: ext,
      mimeType:
        file.type ||
        (ext === "pdf"
          ? "application/pdf"
          : "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
      base64,
    };
  }

  const api = {
    ALLOWED_EXTENSIONS,
    MAX_FILE_SIZE_BYTES,
    getExtension,
    prepareFileForScan,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    global.SecureDataFileScanner = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
