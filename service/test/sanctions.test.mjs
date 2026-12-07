// Unit tests for OFAC SDN address screening (no network, no database).
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseSdnXml, listedIn, normSanctioned } from "../lib/swap/sanctions.js";

// Shape of Treasury's SDN.XML. 0x098B...2f96 is a real SDN entry (Lazarus Group, Ronin bridge theft, added 2022-04-14).
const FIXTURE = `<?xml version="1.0" standalone="yes"?>
<sdnList><publshInformation><Publish_Date>12/02/2026</Publish_Date><Record_Count>19630</Record_Count></publshInformation>
<sdnEntry><uid>1</uid><lastName>LAZARUS GROUP</lastName><idList>
 <id><uid>10</uid><idType>Digital Currency Address - ETH</idType><idNumber>0x098B716B8Aaf21512996dC57EB0615e2383E2f96</idNumber></id>
 <id><uid>11</uid><idType>Digital Currency Address - XBT</idType><idNumber>bc1qexampleexampleexampleexampleexample0000</idNumber></id>
 <id><uid>12</uid><idType>Passport</idType><idNumber>X1234</idNumber></id>
</idList></sdnEntry>
<sdnEntry><uid>2</uid><lastName>EXAMPLE</lastName><idList>
 <id><uid>20</uid><idType>Digital Currency Address - TRX</idType><idNumber>TXexampleTronAddress0000000000000000</idNumber></id>
 <id><uid>21</uid><idType>Digital Currency Address - USDT</idType><idNumber>0x098b716b8aaf21512996dc57eb0615e2383e2f96</idNumber></id>
</idList></sdnEntry></sdnList>`;

test("parses digital-currency addresses and the list version", () => {
  const p = parseSdnXml(FIXTURE);
  assert.equal(p.version, "SDN 12/02/2026 (19630 records)");
  assert.equal(p.entries.length, 3); // the ETH/USDT duplicate collapses, the passport id is ignored
  assert.deepEqual(p.entries.map((e) => e.asset).sort(), ["ETH", "TRX", "XBT"]);
});

test("EVM addresses match case-insensitively, others exactly", () => {
  const set = new Set(parseSdnXml(FIXTURE).entries.map((e) => e.address));
  assert.deepEqual(listedIn(set, ["0x098B716B8AAF21512996DC57EB0615E2383E2F96"]), ["0x098b716b8aaf21512996dc57eb0615e2383e2f96"]);
  assert.deepEqual(listedIn(set, ["TXexampleTronAddress0000000000000000"]), ["TXexampleTronAddress0000000000000000"]);
  assert.deepEqual(listedIn(set, ["txexampletronaddress0000000000000000"]), []);
  assert.deepEqual(listedIn(set, ["0x7A3C5E1f2B9d4c8e6a0b1D3f5E7c9a2b4d6f8E01", null, ""]), []);
  assert.equal(normSanctioned(" 0xABCDEF0123456789abcdef0123456789ABCDEF01 "), "0xabcdef0123456789abcdef0123456789abcdef01");
});
