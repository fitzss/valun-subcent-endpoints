import { withValunTab, createTabClient, verifyProofOffline } from './valun_tab.mjs'
const schema = {type:'object', required:['words'], properties:{words:{type:'integer'}}}
const paid = withValunTab(async ({ text }) => ({ words: text.split(/\s+/).filter(Boolean).length }),
  { priceMicro: 2000, schema })
if (!process.argv.includes('--demo')) paid.listen(8080)
else {
  const client = createTabClient()
  const voucher = client.signCall({amountMicro:2000,schemaSha256:paid.schemaSha256,seq:1})
  const call = await paid({text:'Price anything'},voucher)
  for (const record of [call,paid.settleTab(client.tabId)]) {
    const proof = verifyProofOffline(record.verify_url,{expectedServerPubkeyHex:paid.serverPubkeyHex})
    console.log(proof.schema,'#proof='+proof.proof_fragment.slice(0,24)+'...',call.data)
  }
}
