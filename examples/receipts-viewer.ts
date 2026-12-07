const fs = require("fs")
const path = require("path")

// Lists receipts.json. This viewer only DISPLAYS receipts; it does not verify signatures.
// Verify with verifyReceiptV3 (verifyReceiptV2 for receipts made before SDK 4.0.0) and your own pinned keys (see packages/sdk/README.md).
// From SDK 3.0.0 each entry in receipts.json is a bundle: { receipt, attachment }. The attachment holds the payload
// (and, from SDK 4.0.0 / format 3, the agent's description).
const receiptsFile = path.join(process.cwd(), "receipts.json")

function loadReceipts(): any[] {
  try {
    if (!fs.existsSync(receiptsFile)) {
      console.log("No receipts found yet.")
      return []
    }
    const parsed = JSON.parse(fs.readFileSync(receiptsFile, "utf-8"))
    return Array.isArray(parsed) ? parsed : []
  } catch (err) {
    console.error("Failed to load receipts:", err)
    return []
  }
}

function main() {
  const receipts = loadReceipts()

  console.log("\nAT1C Receipts")
  console.log("====================\n")

  if (receipts.length === 0) {
    console.log("No receipts recorded yet.")
    return
  }

  receipts.forEach((entry: any, i: number) => {
    const r = entry?.receipt ?? entry // SDK 3 saves bundles; older files hold bare receipts
    console.log(`Receipt #${i + 1}`)
    if (r.version === "3" || r.version === "2" || r.version === "1") {
      console.log(`ID: ${r.receipt_id}`)
      console.log(`Approver: ${r.approval?.authority}`)
      console.log(`Agent: ${r.actor?.agent_id}`)
      console.log(`Action: ${r.action?.type} (${r.action?.class}) on ${r.action?.resource}`)
      console.log(`Decision: ${r.decision}`)
      console.log(`Issued: ${r.issued_at}  Expires: ${r.expires_at}`)
      // Format 3 keeps the agent's description in the attachment; formats 1-2 kept it in the receipt.
      const said = entry?.attachment?.description ?? r.action?.description
      if (said !== undefined) console.log(`Agent says (unverified): ${JSON.stringify(said)}`)
    } else {
      console.log(`Legacy pre-v1 receipt (${r.receiptId ?? "no id"}): not verifiable.`)
    }
    console.log("----------------------")
  })
}

main()
