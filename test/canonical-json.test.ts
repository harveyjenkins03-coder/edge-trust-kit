import { describe, expect, it } from "vitest";
import {
  canonicalJson,
  clipForLog,
  formatUtcSeconds,
  parseUtcSeconds,
  roundHalfToEven,
} from "../src/canonical-json.js";

describe("canonicalJson", () => {
  it("sorts nested object keys deterministically with zero whitespace", () => {
    const a = { z: 1, a: { c: true, b: [3, { y: "ok", x: null }] } };
    const b = { a: { b: [3, { x: null, y: "ok" }], c: true }, z: 1 };
    expect(canonicalJson(a)).toBe(canonicalJson(b));
    expect(canonicalJson(a)).toBe('{"a":{"b":[3,{"x":null,"y":"ok"}],"c":true},"z":1}');
  });

  it("drops undefined object properties and encodes undefined array elements as null", () => {
    expect(canonicalJson({ b: undefined, a: [1, undefined, 2] })).toBe('{"a":[1,null,2]}');
  });

  it("rejects non-JSON-serialisable top-level values", () => {
    expect(() => canonicalJson(undefined)).toThrow(TypeError);
  });
});

describe("roundHalfToEven", () => {
  it("matches Python round(x, 4) exact IEEE-754 half-to-even ties", () => {
    expect(roundHalfToEven(0.03125, 4)).toBe(0.0312); // exact binary tie -> even (2)
    expect(roundHalfToEven(0.09375, 4)).toBe(0.0938); // exact binary tie -> even (8)
    expect(roundHalfToEven(1.23456, 4)).toBe(1.2346);
    expect(roundHalfToEven(0, 4)).toBe(0);
    expect(roundHalfToEven(2.5, 0)).toBe(2);
    expect(roundHalfToEven(3.5, 0)).toBe(4);
  });

  it("rejects negative, infinite, or out-of-range inputs", () => {
    expect(() => roundHalfToEven(-1, 4)).toThrow(RangeError);
    expect(() => roundHalfToEven(Number.NaN, 4)).toThrow(RangeError);
    expect(() => roundHalfToEven(Number.POSITIVE_INFINITY, 4)).toThrow(RangeError);
    expect(() => roundHalfToEven(1, 9)).toThrow(RangeError);
  });
});

describe("UTC helpers and log clipping", () => {
  it("formats and strictly parses whole-second UTC timestamps", () => {
    const ts = formatUtcSeconds(1_764_288_350.9);
    expect(ts).toBe("2025-11-28T00:05:50Z");
    expect(parseUtcSeconds(ts)).toBe(1_764_288_350);
    expect(parseUtcSeconds("2025-11-28T00:05:50.123Z")).toBeNull();
    expect(parseUtcSeconds("not-a-date")).toBeNull();
    expect(parseUtcSeconds(12345)).toBeNull();
  });

  it("clips hostile log values to maxLen", () => {
    const huge = "x".repeat(500);
    const clipped = clipForLog(huge, 40);
    expect(clipped.length).toBe(43);
    expect(clipped.endsWith("...")).toBe(true);
  });
});
