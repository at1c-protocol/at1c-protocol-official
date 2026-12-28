import { type DualKeyPair, type DualPublicKey, type DualSignature } from './identityLog';
export declare const KEY_CARD_CONTEXT = "AT1C/key-card/v1";
export declare const KEY_CARD_ACCEPT_CONTEXT = "AT1C/key-card-accept/v1";
/** Fixed list, no free text: a card must not be able to carry a hidden message. */
export declare const KEY_CARD_PURPOSES: readonly ["keys-of-life", "royalty", "agent-approval"];
export type CardPurpose = (typeof KEY_CARD_PURPOSES)[number];
export declare const DEFAULT_CARD_DAYS = 730;
export declare const MAX_CARD_DAYS = 3653;
export interface KeyCard {
    card: string;
    home: DualPublicKey;
    key: {
        alg: 'ML-DSA-65';
        public_key: string;
    };
    purpose: CardPurpose;
    made_at: string;
    ends_at: string;
    /** Card key ID of an earlier everyday key that this one takes over from. */
    replaces?: string;
    signatures: {
        home: DualSignature;
        key: string;
    };
}
export type CardCode = 'OK' | 'SCHEMA' | 'WRONG_HOME' | 'WRONG_PURPOSE' | 'BAD_SIGNATURE' | 'NOT_YET' | 'ENDED' | 'REPLACED';
export interface CardCheck {
    ok: boolean;
    code: CardCode;
    /** Set only when both signatures are good. */
    home?: string;
    key?: string;
}
export interface VerifyKeyCardOptions {
    /** What the checker is using the key for. Always the checker's own choice, never read from the card. */
    purpose: CardPurpose;
    /** The checker's own clock. */
    now: Date;
    /** The home key ID the checker expects ("k:..."), when it already knows one. */
    home?: string;
    /** Other cards the checker has seen. A good one from the same home and purpose that replaces this key ends it. */
    others?: KeyCard[];
}
/** ID of an everyday key: "m:" + sha256 of the raw ML-DSA-65 public key. "k:" is kept for dual keys. */
export declare function cardKeyId(publicKey: string): string;
/** Makes a card. Needs both secrets, so it runs only on the human's own device. */
export declare function buildKeyCard(o: {
    home: DualKeyPair;
    key: {
        publicKey: Uint8Array;
        secretKey: Uint8Array;
    };
    purpose: CardPurpose;
    now: Date;
    days?: number;
    replaces?: string;
}): KeyCard;
/** Checks a card. Never throws. `ok` means: whoever holds this home key also held this everyday key and meant it for this purpose. */
export declare function verifyKeyCard(card: unknown, o: VerifyKeyCardOptions): CardCheck;
//# sourceMappingURL=keyCard.d.ts.map