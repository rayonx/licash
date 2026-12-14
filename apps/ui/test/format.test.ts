import { describe, expect, test } from "bun:test";
import { ago, amountText, charge, digits, formatHubAmount, formatRuneSubunits, feeOf, host, middle, msat, msatDigits, msatGroup, msatOf, parseSats, paying, percent, sat, satsOf, share, shortHost, splitFraction } from "../src/format";

describe("amounts", () => {
  test("grouped, the unit said, msat exact to three decimals", () => {
    expect(sat(12345)).toBe("12,345 sat");
    expect(sat(0)).toBe("0 sat");
    expect(msat(1_000)).toBe("1 sat");
    expect(msat(1_001)).toBe("1.001 sat");
    expect(msat(12_345_500)).toBe("12,345.5 sat");
    expect(msat(1)).toBe("0.001 sat");
    expect(msat(0)).toBe("0 sat");
  });

  test("typed sats read with or without grouping, nothing else", () => {
    expect(parseSats("12,345")).toBe(12345);
    expect(parseSats(" 1 000 sat")).toBe(1000);
    expect(parseSats("0")).toBeNull();
    expect(parseSats("1.5")).toBeNull();
    expect(parseSats("-3")).toBeNull();
    expect(parseSats("")).toBeNull();
  });

  test("an amount typed as sat, to three decimals, in msat; anything else none (Format.kt msatOf)", () => {
    expect(msatOf("12.5")).toBe(12_500);
    expect(msatOf("12,345")).toBe(12_345_000);
    expect(msatOf(".5")).toBe(500);
    expect(msatOf("0.001")).toBe(1);
    expect(msatOf("1.2345")).toBeNull();
    expect(msatOf("1.2.3")).toBeNull();
    expect(msatOf("abc")).toBeNull();
    expect(msatOf("")).toBeNull();
    expect(msatOf(" 7 ")).toBe(7_000);
    expect(msatOf("9".repeat(15))).toBeNull();
  });

  test("the fractional sat counts toward the safe integer limit", () => {
    expect(msatOf("9,007,199,254,740.991")).toBe(Number.MAX_SAFE_INTEGER);
    for (let fraction = 992; fraction <= 999; fraction++) {
      expect(msatOf(`9007199254740.${fraction}`)).toBeNull();
    }
  });

  test("an amount field takes up to three decimals, the whole sat grouped (Amount.kt amountText)", () => {
    expect(amountText("12.5")).toBe("12.5");
    expect(amountText("12345.5")).toBe("12,345.5");
    expect(amountText("12,345.5", "1")).toBe("12,345.5");
    expect(amountText("1.2345")).toBe("1.234");
    expect(amountText(".5")).toBe("0.5");
    expect(amountText(".25")).toBe("0.25");
    expect(amountText("007.5")).toBe("7.5");
    expect(amountText("0012")).toBe("12");
    expect(amountText("1.")).toBe("1.");
    expect(amountText("0.")).toBe("0.");
    expect(amountText("")).toBe("");
    expect(amountText("000")).toBe("");
    expect(amountText("1234567")).toBe("1,234,567");
    // A second point, or anything else, is not typed.
    expect(amountText("1.2.3")).toBe("1.23");
    expect(amountText("5 sat")).toBe("5");
    expect(amountText("12345678901234567")).toBe("123,456,789,012,345");
  });

  test("a comma typed right after the amount is its point, other commas its thousands", () => {
    expect(amountText("12,", "12")).toBe("12.");
    expect(amountText("12,345,", "12,345")).toBe("12,345.");
    expect(amountText(",", "")).toBe("0.");
    expect(amountText("12.5", "12.")).toBe("12.5");
    expect(amountText("12,345", "")).toBe("12,345");
  });

  test("msat as a field shows it, and rounded up to whole sat for Bitcoin", () => {
    expect(msatDigits(12_345_500)).toBe("12,345.5");
    expect(msatDigits(1)).toBe("0.001");
    expect(msatDigits(21_000)).toBe("21");
    expect(msatOf(msatDigits(12_345_500))).toBe(12_345_500);
    expect(satsOf(12_500)).toBe(13);
    expect(satsOf(12_000)).toBe(12);
    expect(satsOf(1)).toBe(1);
  });
});

describe("fees", () => {
  test("equivalent shares and rates round half up at two significant digits", () => {
    for (const [ppm, expected] of [[175, "0.018%"], [255, "0.026%"], [285, "0.029%"], [995, "0.1%"], [1_250, "0.13%"], [99_500, "10%"]] as const) {
      expect(percent(ppm)).toBe(expected);
      expect(share(ppm, 1_000_000)).toBe(expected);
    }
    expect(share(1_749, 10_000_000)).toBe("0.017%");
    expect(share(199, 2_000_000)).toBe("0.01%");
  });

  test("a share in two significant digits, ppm below 0.01%, none for none", () => {
    expect(share(24, 10_000)).toBe("0.24%");
    expect(share(12, 1_000)).toBe("1.2%");
    expect(share(5, 100)).toBe("5%");
    expect(share(12, 100)).toBe("12%");
    expect(share(1, 1_000_000)).toBe("1 ppm");
    expect(share(99, 1_000_000)).toBe("99 ppm");
    expect(share(100, 1_000_000)).toBe("0.01%");
    expect(share(1, 10_000_000)).toBe("<1 ppm");
    expect(share(0, 100)).toBeNull();
  });

  test("from 10% whole numbers, and 100% only for all of it (Format.kt share)", () => {
    expect(share(123, 1_000)).toBe("12%");
    expect(share(1_000, 1_000)).toBe("100%");
    expect(share(999_700, 1_000_000)).toBe("99%");
    expect(share(995_000, 1_000_000)).toBe("99%");
    expect(share(994_000, 1_000_000)).toBe("99%");
    expect(share(6, 5)).toBe("120%");
    expect(share(30, 1)).toBe("3,000%");
  });

  test("every rate says ppm where a percent cannot be read (Format.kt percent)", () => {
    expect(percent(3)).toBe("3 ppm");
    expect(percent(99)).toBe("99 ppm");
    expect(percent(100)).toBe("0.01%");
    expect(percent(5_000)).toBe("0.5%");
    expect(percent(12_345)).toBe("1.2%");
    expect(percent(0)).toBe("0%");
    expect(charge({ base_msat: 0, ppm: 1 })).toBe("1 ppm");
    expect(charge({ base_msat: 1_000, ppm: 1 })).toBe("1 sat + 1 ppm");
    expect(charge({ base_msat: 0, ppm: 0 })).toBe("None");
    const hub = { fee_base_msat: 1_000, fee_output_msat: 100 };
    expect(paying(hub)).toBe("1 sat + 0.1 sat a note");
    expect(paying({ ...hub, fee_base_msat: 0 })).toBe("0.1 sat a note");
    expect(paying({ ...hub, fee_output_msat: 0 })).toBe("1 sat");
  });

  test("compared amounts all show three decimals (Format.kt msatGroup)", () => {
    expect(msatGroup([1_000, 2_000])).toEqual(["1.000 sat", "2.000 sat"]);
    expect(msatGroup([1_500, 2_000, 1])).toEqual(["1.500 sat", "2.000 sat", "0.001 sat"]);
    expect(msatGroup([12_345_000, 500])).toEqual(["12,345.000 sat", "0.500 sat"]);
    expect(msatGroup([])).toEqual([]);
    expect(msat(1_500)).toBe("1.5 sat");
  });

  test("only the decimals of an amount alone are split off (Fraction.kt withFraction)", () => {
    expect(splitFraction("12,345.5 sat")).toEqual(["12,345", ".5", " sat"]);
    expect(splitFraction("0.250")).toEqual(["0", ".250", ""]);
    expect(splitFraction("+0.001")).toEqual(["+0", ".001", ""]);
    for (const text of ["12,345 sat", "None", "0.24%", "1 sat + 0.01%", "Up to 1.5 sat", "1.5 sat · 0.24%"]) expect(splitFraction(text)).toBeNull();
  });

  test("a fee says what it is of, or None", () => {
    expect(feeOf(12_000, 5_000_000)).toBe("12 sat · 0.24%");
    expect(feeOf(0, 5_000_000)).toBe("None");
  });
});

test("a hub by its host", () => {
  expect(host("https://hub.example/")).toBe("hub.example");
  expect(host("http://abc.onion:8338")).toBe("abc.onion:8338");
  expect(host("not a url")).toBe("not a url");
});

test("times as spans", () => {
  const now = 1_000_000;
  expect(ago(now - 10, now)).toBe("just now");
  expect(ago(now - 300, now)).toBe("5 min ago");
  expect(ago(now - 3600, now)).toBe("1 hour ago");
  expect(ago(now - 3 * 86400, now)).toBe("3 days ago");
});

describe("long text", () => {
  const onion = "qydin6isfw7h6h53pawobstqyag3y2yt4dr4e3mmsliarjku4pnrtid.onion";
  test("an onion host by its first eight letters, its port kept", () => {
    expect(shortHost(`http://${onion}`)).toBe("qydin6is….onion");
    expect(shortHost(`http://${onion}:8080/`)).toBe("qydin6is….onion:8080");
  });
  test("other hosts whole, short onions too", () => {
    expect(shortHost("https://hub.mutinynet.example.org/api")).toBe("hub.mutinynet.example.org");
    expect(shortHost("http://abcdefgh.onion")).toBe("abcdefgh.onion");
    expect(shortHost("not a url")).toBe("not a url");
  });
  test("a code by its first 10 and last 8, short ones whole", () => {
    expect(middle("tb1ptq9yxmabcdefghijklmnopq2qk2cdej")).toBe("tb1ptq9yxm…2qk2cdej");
    expect(middle("0123456789ABCDEFGH")).toBe("0123456789ABCDEFGH");
    expect(middle("0123456789ABCDEFGHIJ")).toBe("0123456789…CDEFGHIJ");
  });
});

describe("counts", () => {
  test("digits grouped", () => {
    expect(digits(1234567)).toBe("1,234,567");
  });
});

describe("runes specs", () => {
  test("formats any divisibility 0..=38 and u128::MAX with exact BigInt precision", () => {
    expect(formatRuneSubunits(42001n, 0, "⧉")).toBe("42,001 ⧉");
    expect(formatRuneSubunits(42001n, 2, null)).toBe("420.01 ¤");
    expect(formatRuneSubunits(1n, 8, "₿")).toBe("0.00000001 ₿");
    expect(formatRuneSubunits(10n ** 38n, 38, "🐕")).toBe("1 🐕");
    expect(formatRuneSubunits(340282366920938463463374607431768211455n, 38, "¤")).toBe(
      "3.40282366920938463463374607431768211455 ¤",
    );
  });
  test("formats hub amounts as Runes when asset is present and sats otherwise", () => {
    expect(formatHubAmount(12_345_000, null)).toBe("12,345 sat");
    expect(
      formatHubAmount(42_001_000, {
        divisibility: 8,
        symbol: "⿻",
        unit_subunits: "1000000",
      }),
    ).toBe("420.01 ⿻");
    expect(
      formatHubAmount(2_000, {
        divisibility: 38,
        symbol: "🐕",
        unit_subunits: "100000000000000000000000000000000000000",
      }),
    ).toBe("2 🐕");
  });
});
