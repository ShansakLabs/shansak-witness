'use strict';
// Run only on a private result JSON. Do NOT upload it to a public watcher.
const {ethers}=require('ethers');
const math=require('./bingoMath.cjs');
const {trustConfig,verifyHeader,verifyEvidence,HEADER_ABI,EVIDENCE_ABI,fields,eq,must,uint,hex,addr,read}=require('./verifyBingoRound.cjs');
const abi=ethers.AbiCoder.defaultAbiCoder(),typed=(name,s)=>({[name]:fields(s)});
const STATE=typed('SharedGameState','address account,uint256 generation,uint256 balance,uint256 version,uint256 keeperEpoch,uint256 grantId,uint256 issuedAt,bytes32 evidenceHash');
const CERT=typed('GameplayCertificate','address account,address wallet,address sessionKey,uint256 keeperEpoch,uint256 validFrom,uint256 validUntil,bytes32 salt');
const INTENT=typed('DisputedGameIntent','address account,uint256 generation,uint256 version,uint256 keeperEpoch,uint256 certificateId,bytes32 previousStateDigest,bytes32 gameId,bytes32 rulesHash,bytes32 termsHash,uint256 stake,uint256 maxGrossPayout,bytes32 clientSeed,uint256 nonce,bytes32 clientCommitment,bytes32 serverCommitment,uint256 gameEpoch,uint256 issuedAt,uint256 expiresAt');
const ACCEPT=typed('DisputedGameAcceptance','bytes32 intentDigest,bytes32 playerSignatureHash,uint256 acceptedAt');
const RESULT=ethers.id('Bingo90Result(bytes32 intentHash,bytes32 acceptanceHash,bytes32 headerHash,bytes32 evidenceHash,bytes32 serverSeed,bytes32 randomness,uint256 grossPayout,uint8 disposition)');
const digest=(d,t,v)=>ethers.TypedDataEncoder.hash(d,t,v);
function signed(d,t,v,s,k){must(eq(ethers.verifyTypedData(d,t,v,hex(s,65)),k),'Invalid signed financial evidence');}
function certInfo(d,a,account,epoch){
 const c=a.certificate;
 must(eq(addr(c.account),account)&&c.keeperEpoch===epoch&&uint(epoch)>0n&&!eq(addr(c.wallet),addr(c.sessionKey))&&!eq(hex(c.salt,32),ethers.ZeroHash),'Invalid certificate scope');
 const from=uint(c.validFrom),until=uint(c.validUntil);
 must(until>from&&until-from<=2592000n&&ethers.isHexString(a.walletSignature)&&ethers.dataLength(a.walletSignature)>0&&ethers.dataLength(a.walletSignature)<=8192,'Invalid certificate duration or wallet proof');
 let walletProof='requires_historical_chain_validation';
 if(ethers.dataLength(a.walletSignature)===65)try{if(eq(ethers.verifyTypedData(d,CERT,c,a.walletSignature),c.wallet))walletProof='matching_eoa_signature';}catch{}
 return {cert:c,id:BigInt(digest(d,CERT,c)),from,until,walletProof};
}
function verifyPlayer(t,p){
 const c=trustConfig(t),d=c.domain,sd={...d,name:'ShansakShared',verifyingContract:c.channels};
 must(p&&['pending_ack','acknowledged'].includes(p.status),'Only resolved player JSON is supported');
 const x=p.originalIntent,o=p.outcome,s=p.message;
 must(x&&o&&s,'Missing player evidence');
 const i=x.message,a=x.acceptance.message,b=x.baseState,v=verifyHeader(c,x),auth=certInfo(sd,x.authority,i.account,i.keeperEpoch),key=auth.cert.sessionKey;
 must(p.roundId===x.roundId&&x.eventId===v.h.roundId&&(p.eventId===undefined||p.eventId===x.eventId)&&!eq(key,c.keeper)&&!eq(key,c.witnessSigner),'Invalid result scope');
 must(eq(i.gameId,c.gameId)&&eq(i.rulesHash,c.rulesHash)&&eq(i.serverCommitment,v.h.serverCommitment)&&uint(i.certificateId)===auth.id,'Invalid intent scope');
 must(eq(i.account,b.account)&&i.generation===b.generation&&i.keeperEpoch===b.keeperEpoch&&uint(i.version)===uint(b.version)+1n&&eq(i.previousStateDigest,digest(sd,STATE,b)),'Invalid state transition');
 const issued=uint(i.issuedAt),expires=uint(i.expiresAt),accepted=uint(a.acceptedAt);
 must(issued>=auth.from&&issued>=uint(b.issuedAt)&&expires>issued&&expires-issued<=600n&&expires<=auth.until&&accepted>=issued&&accepted<=expires&&accepted*1000n<v.financialClose&&uint(i.nonce)<=0xffffffffn&&!eq(hex(i.clientCommitment,32),ethers.ZeroHash)&&uint(i.gameEpoch)>0n,'Invalid chronology');
 const prior=x.baseProof;must(eq(digest(sd,STATE,prior.state),i.previousStateDigest),'Invalid base proof');
 if(uint(b.version)>0n){
  const pc=certInfo(sd,prior.authority,b.account,b.keeperEpoch);
  must(uint(b.grantId)===pc.id&&uint(b.issuedAt)>=pc.from&&uint(b.issuedAt)<=pc.until,'Wrong prior certificate');
  signed(sd,STATE,b,prior.playerSignature,pc.cert.sessionKey);signed(sd,STATE,b,prior.keeperSignature,c.keeper);
 }else must(b.grantId==='0'&&eq(b.evidenceHash,ethers.ZeroHash)&&prior.playerSignature==='0x'&&prior.keeperSignature==='0x','Invalid opening state');
 const mask=uint(x.cardMask,64),stake=v.price*BigInt(math.bingoCount(mask)),poolMaximum=math.bingoAvailable(v.price,v.h.capacity,v.h.commissionBps),maximum=stake>poolMaximum?stake:poolMaximum;
 must(math.validBingoMask(mask,v.h.capacity,v.h.perAccount)&&uint(i.stake)===stake&&uint(i.maxGrossPayout)===maximum&&uint(b.balance)>=stake&&o.cardMask===x.cardMask&&o.wagerWei===String(stake),'Invalid stake or maximum');
 const terms=abi.encode([HEADER_ABI,'bytes','uint64'],[v.h,x.headerSignature,x.cardMask]);
 must(eq(terms,x.terms)&&eq(ethers.keccak256(terms),i.termsHash),'Invalid signed terms');
 const ih=digest(d,INTENT,i),ah=digest(d,ACCEPT,a);
 must(eq(ih,x.intentDigest)&&eq(ih,a.intentDigest)&&eq(a.playerSignatureHash,ethers.keccak256(hex(x.intentSignature,65))),'Invalid acceptance binding');
 signed(d,INTENT,i,x.intentSignature,key);signed(d,ACCEPT,a,x.acceptance.signature,c.keeper);
 must(eq(ethers.keccak256(hex(o.clientSecret,32)),i.clientCommitment)&&eq(digest(d,{Bingo90Header:fields('uint64 roundId,bytes32 rulesHash,bytes32 serverCommitment,uint64 drandRound,uint64 betCloseMs,uint64 drawStartMs,uint128 ticketPrice,uint8 capacity,uint8 perAccount,uint8 minPlayers,uint8 maxPlayers,uint16 commissionBps')},o.header),v.digest)&&eq(o.headerSignature,x.headerSignature),'Invalid reveal scope');
 const e={...o.evidence,serverSeed:o.serverSeed},r=verifyEvidence(c,v,e);
 const member=e.roster.some(z=>eq(z.account,i.account)&&eq(z.intentHash,ih)&&eq(z.acceptanceHash,ah)&&z.cardMask===x.cardMask);
 const disposition=!member||r.conflict?3:0;
 const payout=disposition===3?maximum:!r.qualified?stake:math.bingo90Award(r.pot,r.winners.masks,mask);
 const encoded=abi.encode([EVIDENCE_ABI],[o.evidence]);must(eq(encoded,o.encodedEvidence)&&ethers.dataLength(encoded)<=32768,'Invalid encoded dispute evidence');
 const hash=ethers.keccak256(abi.encode(['bytes32','bytes32','bytes32','bytes32','bytes32','bytes32','bytes32','uint256','uint8'],[RESULT,ih,ah,v.digest,ethers.keccak256(encoded),o.serverSeed,r.randomness,payout,disposition]));
 const expected={account:i.account,generation:i.generation,balance:String(uint(b.balance)-stake+payout),version:i.version,keeperEpoch:i.keeperEpoch,grantId:i.certificateId,issuedAt:a.acceptedAt,evidenceHash:hash};
 must(payout<=maximum&&o.payoutWei===String(payout)&&o.disposition===disposition&&eq(o.resultHash,hash)&&eq(digest(sd,STATE,expected),digest(sd,STATE,s)),'Incorrect payout or signed state');
 signed(sd,STATE,s,p.keeperSignature,c.keeper);
 if(p.status==='acknowledged')signed(sd,STATE,s,p.userStateSignature,key);
 return {roomId:v.h.roundId,status:p.status,stakeWei:String(stake),payoutWei:String(payout),disposition,balanceWei:expected.balance,resultHash:hash,walletProof:auth.walletProof,liveCollateralOrWalletMapping:'requires_historical_chain_validation'};
}
module.exports={verifyPlayer};
if(require.main===module)try{const [t,p]=process.argv.slice(2);must(t&&p,'Usage: node verifyBingoPlayer.cjs TRUST.json PRIVATE_RESULT.json');console.log(JSON.stringify(verifyPlayer(read(t),read(p,262144)),null,2));}catch(e){console.error('Private Bingo verification failed:',e.message);process.exitCode=1;}
