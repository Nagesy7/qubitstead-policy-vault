export function send(raw: Uint8Array, appVersion: string) {
  console.log("client", appVersion);
  if (raw.length > 1232) throw new Error("too big");
  return raw;
}
