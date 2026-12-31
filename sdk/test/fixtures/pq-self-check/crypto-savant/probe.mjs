export function checkSize(tx) {
  const version = tx.version; // logged only
  console.log("tx version", version);
  if (tx.bytes.length > 1232) throw new Error("too big");
  return true;
}
export function wireVersion(b) {
  if ((b[0] & 0x80) === 0) return "legacy";
  return b[0] & 0x7f;
}
