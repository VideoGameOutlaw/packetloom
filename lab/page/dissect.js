"use strict";
// A bit-exact mirror of wire.Dissect. The Go tests compare the two.
function bitsOf(b, off, n) {
  let s = "";
  for (let i = off; i < off + n; i++) s += (b[i >> 3] >> (7 - (i & 7))) & 1;
  return s;
}
function hexOf(b, off, n) {
  const s = bitsOf(b, off, n).padStart(Math.ceil(n / 8) * 8, "0");
  let h = "";
  for (let i = 0; i < s.length; i += 4) h += parseInt(s.slice(i, i + 4), 2).toString(16);
  return h;
}
function dissect(b) {
  const out = [];
  let layer = "Ethernet", base = 0;
  const u16 = (p) => (b[p] << 8) | b[p + 1];
  const add = (name, off, n) => {
    const abs = base * 8 + off;
    if (abs + n > b.length * 8 || n <= 0) return false;
    out.push({ layer, name, off: abs, len: n, hex: hexOf(b, abs, n) });
    return true;
  };
  const all = (...fs) => {
    let at = 0;
    for (const [name, n] of fs) { if (!add(name, at, n)) return false; at += n; }
    return true;
  };
  const tcpOptions = (hl) => {
    for (let at = 20; at < hl;) {
      const p = base + at;
      if (p >= b.length) return;
      const k = b[p];
      if (k <= 1) {
        if (!add(["end of options", "no-op"][k], at * 8, 8) || k === 0) return;
        at++;
        continue;
      }
      if (p + 1 >= b.length) return;
      const n = b[p + 1];
      if (n < 2 || at + n > hl || p + n > b.length) return;
      const name = { 2: "MSS", 3: "window scale", 4: "SACK permitted", 5: "SACK", 8: "timestamps" }[k] || "option";
      add(name + " kind", at * 8, 8);
      add(name + " length", at * 8 + 8, 8);
      if (k === 2 && n === 4) add("MSS", at * 8 + 16, 16);
      else if (k === 3 && n === 3) add("shift", at * 8 + 16, 8);
      else if (k === 8 && n === 10) { add("TSval", at * 8 + 16, 32); add("TSecr", at * 8 + 48, 32); }
      else if (k === 5) for (let i = 2; i + 8 <= n; i += 8) { add("left edge", (at + i) * 8, 32); add("right edge", (at + i + 4) * 8, 32); }
      else add(name + " data", at * 8 + 16, (n - 2) * 8);
      at += n;
    }
  };
  const transport = (proto) => {
    if (proto === 6) {
      layer = "TCP";
      if (!all(["source port", 16], ["destination port", 16], ["sequence", 32], ["acknowledgment", 32], ["data offset", 4], ["reserved", 4], ["CWR", 1], ["ECE", 1], ["URG", 1], ["ACK", 1], ["PSH", 1], ["RST", 1], ["SYN", 1], ["FIN", 1], ["window", 16], ["checksum", 16], ["urgent pointer", 16])) return;
      tcpOptions((b[base + 12] >> 4) * 4);
    } else if (proto === 17) {
      layer = "UDP";
      all(["source port", 16], ["destination port", 16], ["length", 16], ["checksum", 16]);
    } else if (proto === 1 || proto === 58) {
      layer = proto === 1 ? "ICMP" : "ICMPv6";
      if (!all(["type", 8], ["code", 8], ["checksum", 16])) return;
      const t = b[base];
      if ((proto === 1 && (t === 8 || t === 0)) || (proto === 58 && (t === 128 || t === 129))) {
        add("identifier", 32, 16);
        add("sequence", 48, 16);
        return;
      }
      add("rest of header", 32, 32);
      if (proto === 58 && (t === 135 || t === 136)) add("target address", 64, 128);
    }
  };
  if (!all(["destination", 48], ["source", 48], ["type", 16])) return out;
  base = 14;
  const type = u16(12);
  if (type === 0x806) {
    layer = "ARP";
    all(["hardware type", 16], ["protocol type", 16], ["hardware length", 8], ["protocol length", 8], ["operation", 16], ["sender MAC", 48], ["sender address", 32], ["target MAC", 48], ["target address", 32]);
  } else if (type === 0x800) {
    layer = "IPv4";
    if (!all(["version", 4], ["header length", 4], ["DSCP", 6], ["ECN", 2], ["total length", 16], ["identification", 16], ["reserved", 1], ["DF", 1], ["MF", 1], ["fragment offset", 13], ["TTL", 8], ["protocol", 8], ["header checksum", 16], ["source", 32], ["destination", 32])) return out;
    const hl = (b[base] & 15) * 4;
    if ((hl > 20 && !add("options", 160, (hl - 20) * 8)) || hl < 20) return out;
    const proto = b[base + 9], frag = u16(base + 6) & 0x1fff;
    base += hl;
    if (frag === 0) transport(proto);
  } else if (type === 0x86dd) {
    layer = "IPv6";
    if (!all(["version", 4], ["DSCP", 6], ["ECN", 2], ["flow label", 20], ["payload length", 16], ["next header", 8], ["hop limit", 8], ["source", 128], ["destination", 128])) return out;
    let next = b[base + 6];
    base += 40;
    for (let i = 0; i < 8; i++) {
      if (next === 0 || next === 43 || next === 60) {
        layer = "IPv6 extension";
        if (!all(["next header", 8], ["length", 8])) return out;
        const n = (b[base + 1] + 1) * 8;
        if (!add("data", 16, n * 8 - 16)) return out;
        next = b[base];
        base += n;
      } else if (next === 44) {
        layer = "IPv6 fragment";
        if (!all(["next header", 8], ["reserved", 8], ["fragment offset", 13], ["reserved 2", 2], ["MF", 1], ["identification", 32])) return out;
        next = b[base];
        if (u16(base + 2) & 0xfff8) return out;
        base += 8;
      } else { transport(next); return out; }
    }
  }
  return out;
}
if (typeof module !== "undefined") module.exports = { dissect, bitsOf };
