/**
 * Timestamps, read as the reference reads them, at microsecond precision.
 *
 * The reference has two readers with different grammars, and so does this:
 *
 * - `parseManifestTimestamp` mirrors `_verify._parse_timestamp` (pydantic's
 *   datetime): `T`, `t` or a space between date and time, optional seconds and
 *   fraction (`.` or `,`), `Z`, `z` or a `+hh:mm`/`+hhmm` offset, and an
 *   offset-free value read as UTC. A bare date is midnight UTC.
 * - `parseApprovalTimestamp` mirrors `_delegation._parse_hitl_approval_timestamp`
 *   (`datetime.fromisoformat` after replacing `Z`): an offset is required, and
 *   lowercase `z` is refused.
 *
 * Both accept a subset of what the reference accepts. Epoch-second strings,
 * ISO 8601 basic format and `fromisoformat`'s any-character separator are
 * refused here, and every caller treats a refused timestamp as failing its
 * check, so a narrower grammar can only make a verdict stricter.
 *
 * Fractions past six digits are truncated, as both reference readers do.
 */

export interface Instant {
  /** Microseconds since 1970-01-01T00:00:00Z. */
  utcMicros: bigint;
  /**
   * Microseconds since 1970-01-01T00:00:00 in the timestamp's own offset. The
   * reference adds durations to the offset-aware value, so its year-9999 limit
   * applies to local wall time; this keeps that value to apply the same limit.
   */
  localMicros: bigint;
}

const MICROS_PER_SECOND = 1_000_000n;
const MICROS_PER_DAY = 86_400n * MICROS_PER_SECOND;

/** 9999-12-31T23:59:59.999999, Python's datetime.max, as local microseconds. */
export const MAX_DATETIME_MICROS = civilMicros(9999, 12, 31, 23, 59, 59, 999_999);

/** 0001-01-01T00:00:00, Python's datetime.min. */
const MIN_DATETIME_MICROS = civilMicros(1, 1, 1, 0, 0, 0, 0);

function daysFromCivil(year: number, month: number, day: number): number {
  // Howard Hinnant's days_from_civil, proleptic Gregorian.
  const y = month <= 2 ? year - 1 : year;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (month + (month > 2 ? -3 : 9)) + 2) / 5) + day - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

function civilMicros(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number,
  micro: number,
): bigint {
  return (
    BigInt(daysFromCivil(year, month, day)) * MICROS_PER_DAY +
    BigInt((hour * 60 + minute) * 60 + second) * MICROS_PER_SECOND +
    BigInt(micro)
  );
}

function daysInMonth(year: number, month: number): number {
  if (month === 2) {
    const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
    return leap ? 29 : 28;
  }
  return [4, 6, 9, 11].includes(month) ? 30 : 31;
}

const MANIFEST_FORM =
  /^(\d{4})-(\d{2})-(\d{2})(?:[Tt ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?(Z|z|[+-]\d{2}:?\d{2})?)?$/;

const APPROVAL_FORM =
  /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?(Z|[+-]\d{2}(?::?\d{2})?)$/;

function build(match: RegExpExecArray, naiveIsUtc: boolean): Instant | null {
  const [, ys, mos, ds, hs, mis, ss, frac, zone] = match;
  const year = Number(ys);
  const month = Number(mos);
  const day = Number(ds);
  const hour = hs === undefined ? 0 : Number(hs);
  const minute = mis === undefined ? 0 : Number(mis);
  const second = ss === undefined ? 0 : Number(ss);
  const micro = frac === undefined ? 0 : Number(frac.slice(0, 6).padEnd(6, "0"));
  if (year < 1 || month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month)) {
    return null;
  }
  if (hour > 23 || minute > 59 || second > 59) {
    return null;
  }
  let offsetMicros = 0n;
  if (zone !== undefined && zone !== "Z" && zone !== "z") {
    const digits = zone.slice(1).replace(":", "");
    const offHours = Number(digits.slice(0, 2));
    const offMinutes = digits.length > 2 ? Number(digits.slice(2)) : 0;
    if (offHours > 23 || offMinutes > 59) {
      return null;
    }
    const sign = zone.startsWith("-") ? -1n : 1n;
    offsetMicros = sign * BigInt((offHours * 60 + offMinutes) * 60) * MICROS_PER_SECOND;
  } else if (zone === undefined && !naiveIsUtc) {
    return null;
  }
  const localMicros = civilMicros(year, month, day, hour, minute, second, micro);
  return { utcMicros: localMicros - offsetMicros, localMicros };
}

/** A manifest `issued_at`, `expires_at` or `approved_at` of a baseline; `null` if unreadable. */
export function parseManifestTimestamp(value: unknown): Instant | null {
  if (typeof value !== "string") {
    return null;
  }
  const match = MANIFEST_FORM.exec(value);
  if (match === null) {
    return null;
  }
  const instant = build(match, true);
  if (instant === null) {
    return null;
  }
  // The reference converts to UTC, which overflows outside Python's datetime range.
  if (instant.utcMicros < MIN_DATETIME_MICROS || instant.utcMicros > MAX_DATETIME_MICROS) {
    return null;
  }
  return { utcMicros: instant.utcMicros, localMicros: instant.utcMicros };
}

/** A HITL approval's `approved_at`; `null` if unreadable or offset-free. */
export function parseApprovalTimestamp(value: unknown): Instant | null {
  if (typeof value !== "string") {
    return null;
  }
  const match = APPROVAL_FORM.exec(value);
  return match === null ? null : build(match, false);
}

/** Microseconds since the epoch for a JavaScript Date. */
export function dateMicros(date: Date): bigint {
  return BigInt(date.getTime()) * 1000n;
}

/** `instant + seconds`, or `null` where the reference's datetime arithmetic overflows. */
export function addSeconds(instant: Instant, seconds: number): bigint | null {
  if (!Number.isFinite(seconds)) {
    return null;
  }
  // timedelta(seconds=...) rounds a fraction to the nearest microsecond.
  const delta = BigInt(Math.round(seconds * 1_000_000));
  if (instant.localMicros + delta > MAX_DATETIME_MICROS || instant.localMicros + delta < MIN_DATETIME_MICROS) {
    return null;
  }
  return instant.utcMicros + delta;
}
