import { timingSafeEqual } from 'node:crypto';

export class DomainVerificationService {
  public matchesTxtRecords(txtRecords: readonly string[], expectedTxtValue: string): boolean {
    const expectedBuf = Buffer.from(expectedTxtValue, 'utf8');
    return txtRecords.some((rawRecord) => {
      const candidate = rawRecord.trim();
      const candidateBuf = Buffer.from(candidate, 'utf8');
      if (candidateBuf.length !== expectedBuf.length) {
        return false;
      }
      return timingSafeEqual(candidateBuf, expectedBuf);
    });
  }
}
