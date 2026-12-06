// Browsers (and Electron/Tauri) have native XML support; kdbxweb only falls back to @xmldom/xmldom
// when they don't. Aliasing it here keeps ~90 KB out of the app. Node tests still use the real package.
export const DOMParser = globalThis.DOMParser;
export const XMLSerializer = globalThis.XMLSerializer;
export default { DOMParser, XMLSerializer };
