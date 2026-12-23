/** @type {Map<string, { window: number; response: Promise<Response> }>} */
const scheduledScans = new Map();

/**
 * Narrow scan bridge for browser/WebView clients. Never forwards a global
 * /Library/Refresh request, and verifies the content type before any mutation.
 * @param {unknown} input
 * @returns {Promise<Response>}
 */
export async function jellyfinMusicRequest(input) {
  if (!input || typeof input !== "object") return Response.json({ error: "Bad request" }, { status: 400 });
  const data = /** @type {Record<string, unknown>} */ (input);
  const host = String(data.host || "").replace(/\/+$/, "");
  const token = String(data.token || "");
  const path = String(data.path || "");
  const method = data.method === "POST" ? "POST" : "GET";
  let root;
  try {
    root = new URL(host);
    if (!["http:", "https:"].includes(root.protocol) || root.username || root.password) throw new Error("Bad host");
  } catch {
    return Response.json({ error: "Invalid Jellyfin address" }, { status: 400 });
  }
  if (!token || /[\r\n"]/.test(token)) return Response.json({ error: "Jellyfin sign-in required" }, { status: 401 });
  const device = String(data.deviceId || "petrify-music").replace(/[^\w.-]/g, "").slice(0, 64) || "petrify-music";
  const scheme = `MediaBrowser Client="Petrify", Device="Petrify", DeviceId="${device}", Version="1.0.0", Token="${token}"`;
  const headers = { "X-Emby-Token": token, Authorization: scheme, "X-Emby-Authorization": scheme };
  const refresh = /^\/Items\/([^/?]+)\/Refresh$/.exec(path.split("?")[0]);
  const readPaths = ["/Library/MediaFolders", "/UserViews", "/Library/VirtualFolders"];
  if (method === "POST" && refresh) {
    const folders = await fetch(`${host}/Library/MediaFolders`, { headers, signal: AbortSignal.timeout(15_000), redirect: "error" });
    if (!folders.ok) return new Response(await folders.text(), { status: folders.status });
    const body = /** @type {{ Items?: { Id?: string; CollectionType?: string }[] }} */ (await folders.json());
    if (!body.Items?.some((folder) => folder.Id === decodeURIComponent(refresh[1]) && folder.CollectionType?.toLowerCase() === "music")) {
      return Response.json({ error: "Only a library with content type Music can be scanned" }, { status: 403 });
    }
    const params = new URLSearchParams({
      Recursive: "true", MetadataRefreshMode: "Default", ImageRefreshMode: "Default",
      ReplaceAllMetadata: "false", ReplaceAllImages: "false",
    });
    const scan = () => fetch(`${host}/Items/${refresh[1]}/Refresh?${params}`, { method, headers, signal: AbortSignal.timeout(30_000), redirect: "error" });
    const key = `${root.href}|${refresh[1]}`;
    if (typeof data.scheduledWindow === "number") {
      const window = data.scheduledWindow;
      if (!Number.isFinite(window) || window > Date.now() || Date.now() - window >= 3 * 60 * 60 * 1000) {
        return Response.json({ error: "The off-hours scan window has ended" }, { status: 400 });
      }
      const previous = scheduledScans.get(key);
      if (previous && Date.now() - previous.window < 24 * 60 * 60 * 1000) return (await previous.response).clone();
      const response = scan();
      scheduledScans.set(key, { window: Date.now(), response });
      try {
        const result = await response;
        if (!result.ok) scheduledScans.delete(key);
        return result.clone();
      } catch (error) {
        scheduledScans.delete(key);
        throw error;
      }
    }
    const result = await scan();
    if (result.ok) scheduledScans.set(key, { window: Date.now(), response: Promise.resolve(result.clone()) });
    return result;
  }
  if (method !== "GET" || !readPaths.includes(path)) return Response.json({ error: "Music request not allowed" }, { status: 400 });
  return fetch(`${host}${path}`, { headers, signal: AbortSignal.timeout(15_000), redirect: "error" });
}
