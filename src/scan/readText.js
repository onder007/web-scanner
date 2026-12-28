// src/scan/readText.js
// Reads a body from a scanned site but never more than maxBytes: Content-Length can be missing or wrong.
// `over` tells that the rest was cancelled.

export async function readText(response, maxBytes) {
  const reader = response.body?.getReader();
  const decoder = new TextDecoder(); // UTF-8, like response.text()
  let text = '';
  let left = maxBytes;
  while (reader) {
    const { done, value } = await reader.read();
    if (done) break;
    text += decoder.decode(value.subarray(0, left), { stream: true });
    if (value.length > left) {
      reader.cancel().catch(() => {});
      return { text, over: true };
    }
    left -= value.length;
  }
  return { text: text + decoder.decode(), over: false };
}
