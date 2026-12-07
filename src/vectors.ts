// EQC-20 V1.1 Canonical Self-Test Vectors (Appendix C, Appendix D J01-J09 & Reference Vectors)

import { PROTOCOL_VERSION, type ParserErrorCode } from "./protocol/constants.ts";
import { parseCanonicalCalldata } from "./protocol/parser.ts";
import { compareLsqrt2GeR, QuantumEvaluator } from "./protocol/quantum.ts";
import { deriveSeed } from "./protocol/seed.ts";

export const APPENDIX_D_PARSER_VECTORS: ReadonlyArray<
  readonly [id: string, hex: string, expectOk: boolean, expectCode: ParserErrorCode | "OK"]
> = [
  [
    "J01",
    "0x646174613a2c7b2270223a226571632d3230222c226f70223a226d696e74222c227469636b223a2251434f48222c22616d74223a2231303030222c22616d74223a2230222c22616e63686f72223a32313335303430302c22716e6f6e6365223a223030303461386631227d",
    false,
    "ERR_SCHEMA",
  ],
  [
    "J02",
    "0x646174613a2c7b2270223a226571632d3230222c226f70223a226d696e74222c227469636b223a2251434f48222c22616d74223a3165332c22616e63686f72223a32313335303430302c22716e6f6e6365223a223030303461386631227d",
    false,
    "ERR_SCHEMA",
  ],
  [
    "J03",
    "0x646174613a2c7b2270223a226571632d3230222c225c7530303730223a226f74686572222c226f70223a226d696e74222c227469636b223a2251434f48222c22616d74223a2231303030222c22616e63686f72223a32313335303430302c22716e6f6e6365223a223030303461386631227d",
    false,
    "ERR_FORBIDDEN_ESCAPE",
  ],
  [
    "J04",
    "0x646174613a2c7b2270223a22655c7530303731632d3230222c226f70223a226d696e74222c227469636b223a2251434f48222c22616d74223a2231303030222c22616e63686f72223a32313335303430302c22716e6f6e6365223a223030303461386631227d",
    false,
    "ERR_FORBIDDEN_ESCAPE",
  ],
  [
    "J05",
    "0x646174613a2c7b2270223a226571632d3230222c226f70223a226d696e74222c227469636b223a2251434f48222c22616d74223a2231303030222c22616e63686f72223a32313335303430302c22716e6f6e6365223a223030303461386631227d00",
    false,
    "ERR_BYTE_RANGE",
  ],
  [
    "J06",
    "0x646174613a2c7b2270223a226571632d3230222c226f70223a226d696e74222c227469636b223a22c0af434f48222c22616d74223a2231303030222c22616e63686f72223a32313335303430302c22716e6f6e6365223a223030303461386631227d",
    false,
    "ERR_BYTE_RANGE",
  ],
  [
    "J07",
    "0x646174613a2c7b2270223a226571632d3230222c226f70223a226d696e74222c227469636b223a2251434f48222c22616d74223a223939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939222c22616e63686f72223a32313335303430302c22716e6f6e6365223a223030303461386631227d",
    false,
    "ERR_SCHEMA",
  ],
  [
    "J08",
    "0x646174613a2c7b2270223a226571632d3230222c226f70223a226d696e74222c227469636b223a2251434f48222c22616d74223a2231303030222c22616e63686f72223a32313335303430302c22716e6f6e6365223a223030303461386631227d",
    true,
    "OK",
  ],
  [
    "J09",
    "0x" +
      Buffer.from(
        'data:,{"op":"mint","p":"eqc-20","tick":"QCOH","amt":"1000","anchor":21350400,"qnonce":"0004a8f1"}',
        "ascii"
      ).toString("hex"),
    false,
    "ERR_SCHEMA",
  ],
];

export const APPENDIX_C_COMPARATOR_VECTORS: ReadonlyArray<
  readonly [L: bigint, R: bigint, expected: boolean]
> = [
  [0n, 0n, true],
  [0n, 1n, false],
  [0n, -1n, true],
  [1n, 1n, true],
  [1n, 2n, false],
  [-1n, 0n, false],
  [-1n, -1n, false],
  [-1n, -2n, true],
];

export function runProtocolSelfTests(): void {
  for (const [L, R, expected] of APPENDIX_C_COMPARATOR_VECTORS) {
    const actual = compareLsqrt2GeR(L, R);
    if (actual !== expected) {
      throw new Error(`Comparator failed for L=${L}, R=${R}: got ${actual}`);
    }
  }

  for (const [id, hex, expOk, expCode] of APPENDIX_D_PARSER_VECTORS) {
    const res = parseCanonicalCalldata(hex);
    if (res.ok !== expOk || (!res.ok && res.code !== expCode)) {
      throw new Error(`Parser vector ${id} mismatch: ${JSON.stringify(res)}`);
    }
  }
}

export function buildCanonicalVectors() {
  runProtocolSelfTests();
  const evaluator = new QuantumEvaluator();

  const baseCtx = {
    chainId: 1,
    deployTxHash: "0x1111111111111111111111111111111111111111111111111111111111111111",
    deployBlockHash: "0x2222222222222222222222222222222222222222222222222222222222222222",
    minerAddress: "0x3333333333333333333333333333333333333333",
    anchorBlockHash: "0x4444444444444444444444444444444444444444444444444444444444444444",
    txNonce: 7,
  };

  const cases = [];
  for (const qnonce of ["00000000", "00000001", "0004a8f1"]) {
    const seed = deriveSeed({ ...baseCtx, qnonce });
    const full = evaluator.evaluate(seed, 550);
    const galois = evaluator.auditGaloisInvariants();
    if (!galois.withinInt32Bound) {
      throw new Error(`Galois invariant violation on qnonce=${qnonce}`);
    }
    const fast = evaluator.evaluateFastSummary(seed, 550);
    if (
      fast.passed !== full.passed ||
      fast.bestDetector !== full.bestDetector ||
      fast.bestX.toString() !== full.bestX ||
      fast.bestY.toString() !== full.bestY
    ) {
      throw new Error(`Radix-4 fast path diverged from Radix-2 reference on qnonce=${qnonce}`);
    }

    cases.push({
      qnonce,
      seedHex: seed.toString("hex"),
      passedAt550Ppm: full.passed,
      detectors: full.detectors,
      bestDetector: full.bestDetector,
      bestAmplitude: full.bestAmplitude,
      bestX: full.bestX,
      bestY: full.bestY,
      stage0Phases: full.stageSchedule[0]!.phases,
      stage0Cnots: full.stageSchedule[0]!.cnots,
    });
  }

  return {
    protocol: PROTOCOL_VERSION,
    selfTestsPassed: true,
    cases,
  };
}
