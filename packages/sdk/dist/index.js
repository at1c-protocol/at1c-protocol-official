"use strict";
/**
 * AT1C Protocol SDK
 * The Human Authorisation Layer — receipt format 3
 *
 * No action without consent. No consent without proof.
 *
 * @example
 * ```typescript
 * import { AT1C } from '@at1c/sdk'
 *
 * const at1c = new AT1C({ authority: 'did:web:example.com#user-1', audience: 'gate.example.com' })
 *
 * const result = await at1c.enforce(
 *   {
 *     agentId: 'agent_payments',
 *     action: 'send_payment',
 *     resource: 'acct:123',
 *     payload: { amount: 500, currency: 'GBP' },
 *   },
 *   async (payload) => sendPayment(payload)
 * )
 *
 * if (result.status === 'approved') {
 *   console.log('Receipt ID:', result.receipt.receipt_id)
 * }
 * ```
 *
 * Level 1 (this client) keeps the approver key in the same OS account as the agent: it stops
 * mistakes, not a hijacked agent. See docs/STATUS.md.
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.auditRepoReceipts = exports.MAX_REPO_LIST_CHARS = exports.MAX_REPO_FILES = exports.isRepoPayload = exports.showPath = exports.renderRepoFiles = exports.REPO_MERGE_TYPE = exports.receiptPathFor = exports.repoApprovalRequest = exports.mergeWithReceipt = exports.RECEIPTS_DIR = exports.REPO_PAYLOAD_KIND = exports.RepoPayloadError = exports.repoPayloadFor = exports.readRepoChanges = exports.makeRepoPayload = exports.agentIdFor = exports.verifyAgentCertificateV1 = exports.IDENTITY_LOG_CONTEXT = exports.CURRENT_RECEIPT_FORMAT = exports.RECEIPT_CONTEXT_V2 = exports.RECEIPT_CONTEXT_V3 = exports.RECEIPT_CONTEXT = exports.attachmentHashOf = exports.jcs = exports.verifyReceiptV2 = exports.verifyReceiptV3 = exports.getPublicKeyFromFile = exports.loadOrCreateKeyPair = exports.loadKeyPair = exports.saveKeyPair = exports.hexToSecretKey = exports.hexToPublicKey = exports.secretKeyToHex = exports.publicKeyToHex = exports.generateKeyPair = exports.guardianReceiptRule = exports.fileRevocationList = exports.NO_REVOCATIONS = exports.approveAndRun = exports.MemoryNonceStore = exports.FileNonceStore = exports.Gate = exports.receiptOnly = exports.newReceiptId = exports.renderRequest = exports.LocalKeyApprover = exports.sanitiseAuthority = exports.terminalPrompt = exports.AT1C = void 0;
exports.DEFAULT_GUARDIAN_WAIT_S = exports.MIN_GUARDIAN_QUIET_S = exports.DEFAULT_GUARDIAN_QUIET_S = exports.DEFAULT_SUCCEED_WAIT_S = exports.MIN_CLAIM_WINDOW_S = exports.DEFAULT_CLAIM_WINDOW_S = exports.MIN_HEIR_QUIET_S = exports.DEFAULT_HEIR_QUIET_S = exports.STAND_DOWN_WAIT_S = exports.ALARM_KEY_CONTEXT = exports.alarmKeyProof = exports.identityPausedAuthorities = exports.identityAlarmKeys = exports.identityProtected = exports.MAX_HEIR_DEPTH = exports.identityGuardians = exports.identityDualKeys = exports.identityRoles = exports.identityAuthority = exports.identityPinnedKeys = exports.replayIdentity = exports.signStatement = exports.signEntry = exports.buildNext = exports.buildCreate = exports.identityIdOf = exports.entryDigest = exports.isDualPublicKey = exports.keyIdOf = exports.dualKeygen = exports.DUAL_ALGS = exports.GATE_POLICY_CONTEXT = exports.MANDATE_CANCEL_CONTEXT = exports.MANDATE_CONTEXT = exports.inGuardianScope = exports.withPartnerKey = exports.newRecordId = exports.policyLoosens = exports.policyShapeOk = exports.cancelShapeOk = exports.modeRecordShapeOk = exports.checkGatePolicy = exports.checkCancel = exports.checkModeRecord = exports.renderModeRecord = exports.makeGatePolicy = exports.makeCancel = exports.makeModeRecord = exports.ModeStateDir = exports.ModeGate = void 0;
exports.MAX_CARD_DAYS = exports.DEFAULT_CARD_DAYS = exports.KEY_CARD_PURPOSES = exports.KEY_CARD_ACCEPT_CONTEXT = exports.KEY_CARD_CONTEXT = exports.cardKeyId = exports.verifyKeyCard = exports.buildKeyCard = exports.UnlockedKey = exports.openKeyFile = exports.writeKeyFile = exports.unlockKey = exports.lockKey = exports.codesTooClose = exports.codeProblem = exports.newLongPhrase = exports.IDLE_REST_MS = exports.MAX_WRONG_CODES = exports.CODE_DIGITS = exports.PHRASE_WORDS = exports.KEY_FILE_LABEL = exports.FileNoteMailbox = exports.openNote = exports.sealNote = exports.makeNote = exports.alarmKeygen = exports.NOTE_SIZE = exports.DURESS_NOTE_CONTEXT = exports.IDENTITY_WITNESS_CONTEXT = exports.DEFAULT_RULES = exports.FileIdentityMemory = exports.MemoryIdentityMemory = void 0;
// ── Core client ───────────────────────────────────────────────────────────────
var client_1 = require("./src/client");
Object.defineProperty(exports, "AT1C", { enumerable: true, get: function () { return client_1.AT1C; } });
Object.defineProperty(exports, "terminalPrompt", { enumerable: true, get: function () { return client_1.terminalPrompt; } });
Object.defineProperty(exports, "sanitiseAuthority", { enumerable: true, get: function () { return client_1.sanitiseAuthority; } });
// ── Approver and Gate (receipt format 3) ──────────────────────────────────────
var approver_1 = require("./src/approver");
Object.defineProperty(exports, "LocalKeyApprover", { enumerable: true, get: function () { return approver_1.LocalKeyApprover; } });
Object.defineProperty(exports, "renderRequest", { enumerable: true, get: function () { return approver_1.renderRequest; } });
Object.defineProperty(exports, "newReceiptId", { enumerable: true, get: function () { return approver_1.newReceiptId; } });
Object.defineProperty(exports, "receiptOnly", { enumerable: true, get: function () { return approver_1.receiptOnly; } });
var gate_1 = require("./src/gate");
Object.defineProperty(exports, "Gate", { enumerable: true, get: function () { return gate_1.Gate; } });
Object.defineProperty(exports, "FileNonceStore", { enumerable: true, get: function () { return gate_1.FileNonceStore; } });
Object.defineProperty(exports, "MemoryNonceStore", { enumerable: true, get: function () { return gate_1.MemoryNonceStore; } });
Object.defineProperty(exports, "approveAndRun", { enumerable: true, get: function () { return gate_1.approveAndRun; } });
Object.defineProperty(exports, "NO_REVOCATIONS", { enumerable: true, get: function () { return gate_1.NO_REVOCATIONS; } });
Object.defineProperty(exports, "fileRevocationList", { enumerable: true, get: function () { return gate_1.fileRevocationList; } });
Object.defineProperty(exports, "guardianReceiptRule", { enumerable: true, get: function () { return gate_1.guardianReceiptRule; } });
// ── Key helpers (the pre-v1 receipt functions were removed in 2.0.0) ─────────
var crypto_1 = require("./src/crypto");
Object.defineProperty(exports, "generateKeyPair", { enumerable: true, get: function () { return crypto_1.generateKeyPair; } });
Object.defineProperty(exports, "publicKeyToHex", { enumerable: true, get: function () { return crypto_1.publicKeyToHex; } });
Object.defineProperty(exports, "secretKeyToHex", { enumerable: true, get: function () { return crypto_1.secretKeyToHex; } });
Object.defineProperty(exports, "hexToPublicKey", { enumerable: true, get: function () { return crypto_1.hexToPublicKey; } });
Object.defineProperty(exports, "hexToSecretKey", { enumerable: true, get: function () { return crypto_1.hexToSecretKey; } });
// ── Key management ────────────────────────────────────────────────────────────
var keys_1 = require("./src/keys");
Object.defineProperty(exports, "saveKeyPair", { enumerable: true, get: function () { return keys_1.saveKeyPair; } });
Object.defineProperty(exports, "loadKeyPair", { enumerable: true, get: function () { return keys_1.loadKeyPair; } });
Object.defineProperty(exports, "loadOrCreateKeyPair", { enumerable: true, get: function () { return keys_1.loadOrCreateKeyPair; } });
Object.defineProperty(exports, "getPublicKeyFromFile", { enumerable: true, get: function () { return keys_1.getPublicKeyFromFile; } });
// ── Verification (format 3; format 2 read-only for audits; format 1 refused) ──
var verify_1 = require("./src/verify");
Object.defineProperty(exports, "verifyReceiptV3", { enumerable: true, get: function () { return verify_1.verifyReceiptV3; } });
Object.defineProperty(exports, "verifyReceiptV2", { enumerable: true, get: function () { return verify_1.verifyReceiptV2; } });
Object.defineProperty(exports, "jcs", { enumerable: true, get: function () { return verify_1.jcs; } });
Object.defineProperty(exports, "attachmentHashOf", { enumerable: true, get: function () { return verify_1.attachmentHashOf; } });
Object.defineProperty(exports, "RECEIPT_CONTEXT", { enumerable: true, get: function () { return verify_1.RECEIPT_CONTEXT; } });
Object.defineProperty(exports, "RECEIPT_CONTEXT_V3", { enumerable: true, get: function () { return verify_1.RECEIPT_CONTEXT_V3; } });
Object.defineProperty(exports, "RECEIPT_CONTEXT_V2", { enumerable: true, get: function () { return verify_1.RECEIPT_CONTEXT_V2; } });
Object.defineProperty(exports, "CURRENT_RECEIPT_FORMAT", { enumerable: true, get: function () { return verify_1.CURRENT_RECEIPT_FORMAT; } });
Object.defineProperty(exports, "IDENTITY_LOG_CONTEXT", { enumerable: true, get: function () { return verify_1.IDENTITY_LOG_CONTEXT; } });
// ── Agent certificates ────────────────────────────────────────────────────────
var agentCert_1 = require("./src/agentCert");
Object.defineProperty(exports, "verifyAgentCertificateV1", { enumerable: true, get: function () { return agentCert_1.verifyAgentCertificateV1; } });
Object.defineProperty(exports, "agentIdFor", { enumerable: true, get: function () { return agentCert_1.agentIdFor; } });
// ── Repository receipts: the "finished files" payload (draft spec) ────────────
var repo_1 = require("./src/repo");
Object.defineProperty(exports, "makeRepoPayload", { enumerable: true, get: function () { return repo_1.makeRepoPayload; } });
Object.defineProperty(exports, "readRepoChanges", { enumerable: true, get: function () { return repo_1.readRepoChanges; } });
Object.defineProperty(exports, "repoPayloadFor", { enumerable: true, get: function () { return repo_1.repoPayloadFor; } });
Object.defineProperty(exports, "RepoPayloadError", { enumerable: true, get: function () { return repo_1.RepoPayloadError; } });
Object.defineProperty(exports, "REPO_PAYLOAD_KIND", { enumerable: true, get: function () { return repo_1.REPO_PAYLOAD_KIND; } });
Object.defineProperty(exports, "RECEIPTS_DIR", { enumerable: true, get: function () { return repo_1.RECEIPTS_DIR; } });
var repoGate_1 = require("./src/repoGate");
Object.defineProperty(exports, "mergeWithReceipt", { enumerable: true, get: function () { return repoGate_1.mergeWithReceipt; } });
Object.defineProperty(exports, "repoApprovalRequest", { enumerable: true, get: function () { return repoGate_1.repoApprovalRequest; } });
Object.defineProperty(exports, "receiptPathFor", { enumerable: true, get: function () { return repoGate_1.receiptPathFor; } });
Object.defineProperty(exports, "REPO_MERGE_TYPE", { enumerable: true, get: function () { return repoGate_1.REPO_MERGE_TYPE; } });
var repoDisplay_1 = require("./src/repoDisplay");
Object.defineProperty(exports, "renderRepoFiles", { enumerable: true, get: function () { return repoDisplay_1.renderRepoFiles; } });
Object.defineProperty(exports, "showPath", { enumerable: true, get: function () { return repoDisplay_1.showPath; } });
Object.defineProperty(exports, "isRepoPayload", { enumerable: true, get: function () { return repoDisplay_1.isRepoPayload; } });
Object.defineProperty(exports, "MAX_REPO_FILES", { enumerable: true, get: function () { return repoDisplay_1.MAX_REPO_FILES; } });
Object.defineProperty(exports, "MAX_REPO_LIST_CHARS", { enumerable: true, get: function () { return repoDisplay_1.MAX_REPO_LIST_CHARS; } });
var repoAudit_1 = require("./src/repoAudit");
Object.defineProperty(exports, "auditRepoReceipts", { enumerable: true, get: function () { return repoAudit_1.auditRepoReceipts; } });
// ── Approval modes (spec/approval-modes.md, format 1) ─────────────────────────
var approvalModes_1 = require("./src/approvalModes");
Object.defineProperty(exports, "ModeGate", { enumerable: true, get: function () { return approvalModes_1.ModeGate; } });
Object.defineProperty(exports, "ModeStateDir", { enumerable: true, get: function () { return approvalModes_1.ModeStateDir; } });
Object.defineProperty(exports, "makeModeRecord", { enumerable: true, get: function () { return approvalModes_1.makeModeRecord; } });
Object.defineProperty(exports, "makeCancel", { enumerable: true, get: function () { return approvalModes_1.makeCancel; } });
Object.defineProperty(exports, "makeGatePolicy", { enumerable: true, get: function () { return approvalModes_1.makeGatePolicy; } });
Object.defineProperty(exports, "renderModeRecord", { enumerable: true, get: function () { return approvalModes_1.renderModeRecord; } });
Object.defineProperty(exports, "checkModeRecord", { enumerable: true, get: function () { return approvalModes_1.checkModeRecord; } });
Object.defineProperty(exports, "checkCancel", { enumerable: true, get: function () { return approvalModes_1.checkCancel; } });
Object.defineProperty(exports, "checkGatePolicy", { enumerable: true, get: function () { return approvalModes_1.checkGatePolicy; } });
Object.defineProperty(exports, "modeRecordShapeOk", { enumerable: true, get: function () { return approvalModes_1.modeRecordShapeOk; } });
Object.defineProperty(exports, "cancelShapeOk", { enumerable: true, get: function () { return approvalModes_1.cancelShapeOk; } });
Object.defineProperty(exports, "policyShapeOk", { enumerable: true, get: function () { return approvalModes_1.policyShapeOk; } });
Object.defineProperty(exports, "policyLoosens", { enumerable: true, get: function () { return approvalModes_1.policyLoosens; } });
Object.defineProperty(exports, "newRecordId", { enumerable: true, get: function () { return approvalModes_1.newRecordId; } });
Object.defineProperty(exports, "withPartnerKey", { enumerable: true, get: function () { return approvalModes_1.withPartnerKey; } });
Object.defineProperty(exports, "inGuardianScope", { enumerable: true, get: function () { return approvalModes_1.inGuardianScope; } });
Object.defineProperty(exports, "MANDATE_CONTEXT", { enumerable: true, get: function () { return approvalModes_1.MANDATE_CONTEXT; } });
Object.defineProperty(exports, "MANDATE_CANCEL_CONTEXT", { enumerable: true, get: function () { return approvalModes_1.MANDATE_CANCEL_CONTEXT; } });
Object.defineProperty(exports, "GATE_POLICY_CONTEXT", { enumerable: true, get: function () { return approvalModes_1.GATE_POLICY_CONTEXT; } });
Object.defineProperty(exports, "DUAL_ALGS", { enumerable: true, get: function () { return approvalModes_1.DUAL_ALGS; } });
// ── Identity log (spec/identity-log.md, format 1, batches 1 and 2) ────────────
var identityLog_1 = require("./src/identityLog");
Object.defineProperty(exports, "dualKeygen", { enumerable: true, get: function () { return identityLog_1.dualKeygen; } });
Object.defineProperty(exports, "keyIdOf", { enumerable: true, get: function () { return identityLog_1.keyIdOf; } });
Object.defineProperty(exports, "isDualPublicKey", { enumerable: true, get: function () { return identityLog_1.isDualPublicKey; } });
Object.defineProperty(exports, "entryDigest", { enumerable: true, get: function () { return identityLog_1.entryDigest; } });
Object.defineProperty(exports, "identityIdOf", { enumerable: true, get: function () { return identityLog_1.identityIdOf; } });
Object.defineProperty(exports, "buildCreate", { enumerable: true, get: function () { return identityLog_1.buildCreate; } });
Object.defineProperty(exports, "buildNext", { enumerable: true, get: function () { return identityLog_1.buildNext; } });
Object.defineProperty(exports, "signEntry", { enumerable: true, get: function () { return identityLog_1.signEntry; } });
Object.defineProperty(exports, "signStatement", { enumerable: true, get: function () { return identityLog_1.signStatement; } });
Object.defineProperty(exports, "replayIdentity", { enumerable: true, get: function () { return identityLog_1.replayIdentity; } });
Object.defineProperty(exports, "identityPinnedKeys", { enumerable: true, get: function () { return identityLog_1.identityPinnedKeys; } });
Object.defineProperty(exports, "identityAuthority", { enumerable: true, get: function () { return identityLog_1.identityAuthority; } });
Object.defineProperty(exports, "identityRoles", { enumerable: true, get: function () { return identityLog_1.identityRoles; } });
Object.defineProperty(exports, "identityDualKeys", { enumerable: true, get: function () { return identityLog_1.identityDualKeys; } });
Object.defineProperty(exports, "identityGuardians", { enumerable: true, get: function () { return identityLog_1.identityGuardians; } });
Object.defineProperty(exports, "MAX_HEIR_DEPTH", { enumerable: true, get: function () { return identityLog_1.MAX_HEIR_DEPTH; } });
Object.defineProperty(exports, "identityProtected", { enumerable: true, get: function () { return identityLog_1.identityProtected; } });
Object.defineProperty(exports, "identityAlarmKeys", { enumerable: true, get: function () { return identityLog_1.identityAlarmKeys; } });
Object.defineProperty(exports, "identityPausedAuthorities", { enumerable: true, get: function () { return identityLog_1.identityPausedAuthorities; } });
Object.defineProperty(exports, "alarmKeyProof", { enumerable: true, get: function () { return identityLog_1.alarmKeyProof; } });
Object.defineProperty(exports, "ALARM_KEY_CONTEXT", { enumerable: true, get: function () { return identityLog_1.ALARM_KEY_CONTEXT; } });
Object.defineProperty(exports, "STAND_DOWN_WAIT_S", { enumerable: true, get: function () { return identityLog_1.STAND_DOWN_WAIT_S; } });
Object.defineProperty(exports, "DEFAULT_HEIR_QUIET_S", { enumerable: true, get: function () { return identityLog_1.DEFAULT_HEIR_QUIET_S; } });
Object.defineProperty(exports, "MIN_HEIR_QUIET_S", { enumerable: true, get: function () { return identityLog_1.MIN_HEIR_QUIET_S; } });
Object.defineProperty(exports, "DEFAULT_CLAIM_WINDOW_S", { enumerable: true, get: function () { return identityLog_1.DEFAULT_CLAIM_WINDOW_S; } });
Object.defineProperty(exports, "MIN_CLAIM_WINDOW_S", { enumerable: true, get: function () { return identityLog_1.MIN_CLAIM_WINDOW_S; } });
Object.defineProperty(exports, "DEFAULT_SUCCEED_WAIT_S", { enumerable: true, get: function () { return identityLog_1.DEFAULT_SUCCEED_WAIT_S; } });
Object.defineProperty(exports, "DEFAULT_GUARDIAN_QUIET_S", { enumerable: true, get: function () { return identityLog_1.DEFAULT_GUARDIAN_QUIET_S; } });
Object.defineProperty(exports, "MIN_GUARDIAN_QUIET_S", { enumerable: true, get: function () { return identityLog_1.MIN_GUARDIAN_QUIET_S; } });
Object.defineProperty(exports, "DEFAULT_GUARDIAN_WAIT_S", { enumerable: true, get: function () { return identityLog_1.DEFAULT_GUARDIAN_WAIT_S; } });
Object.defineProperty(exports, "MemoryIdentityMemory", { enumerable: true, get: function () { return identityLog_1.MemoryIdentityMemory; } });
Object.defineProperty(exports, "FileIdentityMemory", { enumerable: true, get: function () { return identityLog_1.FileIdentityMemory; } });
Object.defineProperty(exports, "DEFAULT_RULES", { enumerable: true, get: function () { return identityLog_1.DEFAULT_RULES; } });
Object.defineProperty(exports, "IDENTITY_WITNESS_CONTEXT", { enumerable: true, get: function () { return identityLog_1.IDENTITY_WITNESS_CONTEXT; } });
// ── Duress notes (spec/identity-log.md §12) ────────────────────────────────────
var duressNote_1 = require("./src/duressNote");
Object.defineProperty(exports, "DURESS_NOTE_CONTEXT", { enumerable: true, get: function () { return duressNote_1.DURESS_NOTE_CONTEXT; } });
Object.defineProperty(exports, "NOTE_SIZE", { enumerable: true, get: function () { return duressNote_1.NOTE_SIZE; } });
Object.defineProperty(exports, "alarmKeygen", { enumerable: true, get: function () { return duressNote_1.alarmKeygen; } });
Object.defineProperty(exports, "makeNote", { enumerable: true, get: function () { return duressNote_1.makeNote; } });
Object.defineProperty(exports, "sealNote", { enumerable: true, get: function () { return duressNote_1.sealNote; } });
Object.defineProperty(exports, "openNote", { enumerable: true, get: function () { return duressNote_1.openNote; } });
Object.defineProperty(exports, "FileNoteMailbox", { enumerable: true, get: function () { return duressNote_1.FileNoteMailbox; } });
// ── Locked key file (spec/key-file.md) ────────────────────────────────────────
var keyFile_1 = require("./src/keyFile");
Object.defineProperty(exports, "KEY_FILE_LABEL", { enumerable: true, get: function () { return keyFile_1.KEY_FILE_LABEL; } });
Object.defineProperty(exports, "PHRASE_WORDS", { enumerable: true, get: function () { return keyFile_1.PHRASE_WORDS; } });
Object.defineProperty(exports, "CODE_DIGITS", { enumerable: true, get: function () { return keyFile_1.CODE_DIGITS; } });
Object.defineProperty(exports, "MAX_WRONG_CODES", { enumerable: true, get: function () { return keyFile_1.MAX_WRONG_CODES; } });
Object.defineProperty(exports, "IDLE_REST_MS", { enumerable: true, get: function () { return keyFile_1.IDLE_REST_MS; } });
Object.defineProperty(exports, "newLongPhrase", { enumerable: true, get: function () { return keyFile_1.newLongPhrase; } });
Object.defineProperty(exports, "codeProblem", { enumerable: true, get: function () { return keyFile_1.codeProblem; } });
Object.defineProperty(exports, "codesTooClose", { enumerable: true, get: function () { return keyFile_1.codesTooClose; } });
Object.defineProperty(exports, "lockKey", { enumerable: true, get: function () { return keyFile_1.lockKey; } });
Object.defineProperty(exports, "unlockKey", { enumerable: true, get: function () { return keyFile_1.unlockKey; } });
Object.defineProperty(exports, "writeKeyFile", { enumerable: true, get: function () { return keyFile_1.writeKeyFile; } });
Object.defineProperty(exports, "openKeyFile", { enumerable: true, get: function () { return keyFile_1.openKeyFile; } });
Object.defineProperty(exports, "UnlockedKey", { enumerable: true, get: function () { return keyFile_1.UnlockedKey; } });
// ── Home key and key cards (one human, one home key, a separate key for each use) ─────────────────────────────────
var keyCard_1 = require("./src/keyCard");
Object.defineProperty(exports, "buildKeyCard", { enumerable: true, get: function () { return keyCard_1.buildKeyCard; } });
Object.defineProperty(exports, "verifyKeyCard", { enumerable: true, get: function () { return keyCard_1.verifyKeyCard; } });
Object.defineProperty(exports, "cardKeyId", { enumerable: true, get: function () { return keyCard_1.cardKeyId; } });
Object.defineProperty(exports, "KEY_CARD_CONTEXT", { enumerable: true, get: function () { return keyCard_1.KEY_CARD_CONTEXT; } });
Object.defineProperty(exports, "KEY_CARD_ACCEPT_CONTEXT", { enumerable: true, get: function () { return keyCard_1.KEY_CARD_ACCEPT_CONTEXT; } });
Object.defineProperty(exports, "KEY_CARD_PURPOSES", { enumerable: true, get: function () { return keyCard_1.KEY_CARD_PURPOSES; } });
Object.defineProperty(exports, "DEFAULT_CARD_DAYS", { enumerable: true, get: function () { return keyCard_1.DEFAULT_CARD_DAYS; } });
Object.defineProperty(exports, "MAX_CARD_DAYS", { enumerable: true, get: function () { return keyCard_1.MAX_CARD_DAYS; } });
//# sourceMappingURL=index.js.map