const version = "1.0.0";
export function send(tx) {
  if (tx.length > 1232) throw new Error("too big");
}
