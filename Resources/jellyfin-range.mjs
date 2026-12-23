/**
 * Reconstruct a missing Content-Range only when the requested range and body
 * length identify the bytes returned by the upstream server.
 * @param {string | null | undefined} range
 * @param {number} fileSize
 * @param {number} contentLength
 */
export function missingContentRange(range, fileSize, contentLength) {
  if (!Number.isSafeInteger(fileSize) || fileSize <= 0 ||
      !Number.isSafeInteger(contentLength) || contentLength <= 0 || contentLength > fileSize) return null;
  if (!range) {
    if (contentLength === fileSize) return { status: 200, contentRange: null };
    return null;
  }
  const match = /^bytes=(\d*)-(\d*)$/i.exec(range.trim());
  if (!match || (!match[1] && !match[2])) return null;
  if (!match[1]) {
    const suffixLength = Number(match[2]);
    if (!Number.isSafeInteger(suffixLength) || suffixLength <= 0 ||
        contentLength !== Math.min(suffixLength, fileSize)) return null;
    return { status: 206, contentRange: `bytes ${fileSize - contentLength}-${fileSize - 1}/${fileSize}` };
  }
  const start = Number(match[1]);
  const requestedEnd = match[2] ? Number(match[2]) : fileSize - 1;
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(requestedEnd) ||
      start >= fileSize || requestedEnd < start ||
      contentLength > Math.min(fileSize - 1, requestedEnd) - start + 1) return null;
  return { status: 206, contentRange: `bytes ${start}-${start + contentLength - 1}/${fileSize}` };
}
