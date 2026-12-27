'use strict';
// Offline public Bingo v1 verifier. Only ethers and noble/curves required;
// no project backend, private config, native module, or RPC.
const {ethers}=require('ethers');
const {bls12_381:bls}=require('@noble/curves/bls12-381');
const math=require('./bingoMath.cjs');
const abi=ethers.AbiCoder.defaultAbiCoder();
const eq=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.toLowerCase()===b.toLowerCase();
function must(ok,msg){if(!ok)throw Error(msg);}
function uint(s,bits=256){must(typeof s==='string'&&/^(0|[1-9][0-9]{0,77})$/.test(s)&&BigInt(s)<2n**BigInt(bits),'Invalid unsigned integer');return BigInt(s);}
function hex(s,n){must(typeof s==='string'&&ethers.isHexString(s,n),'Invalid hex field');return s;}
function addr(s){must(ethers.isAddress(s)&&!eq(s,ethers.ZeroAddress),'Invalid address');return ethers.getAddress(s);}
const fields=s=>s.split(',').map(p=>{const [type,name]=p.split(' ');return {type,name};});
const HEADER={Bingo90Header:fields('uint64 roundId,bytes32 rulesHash,bytes32 serverCommitment,uint64 drandRound,uint64 betCloseMs,uint64 drawStartMs,uint128 ticketPrice,uint8 capacity,uint8 perAccount,uint8 minPlayers,uint8 maxPlayers,uint16 commissionBps')};
const HEADER_ABI='tuple('+HEADER.Bingo90Header.map(f=>f.type+' '+f.name).join(',')+')';
const ENTRY_ABI='tuple(address account,bytes32 intentHash,bytes32 acceptanceHash,uint64 cardMask)';
const SEAL={Bingo90RosterSeal:fields('bytes32 headerHash,bytes32 rosterHash,uint64 sealedAtMs')};
const SEAL_ABI='tuple(bytes32 headerHash,bytes32 rosterHash,uint64 sealedAtMs)';
const EVIDENCE_ABI=`tuple(${ENTRY_ABI}[] roster,${SEAL_ABI} seal,bytes sealSignature,bytes signaturePoint,${SEAL_ABI} conflictingSeal,bytes conflictingSignature)`;
const HEAD={Bingo90VerifiedWitnessHead:fields('uint64 logSeq,bytes32 logHash,bool backingRequired')};
const Q={chainHash:'0x52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971',publicKey:'0x83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a',scheme:'bls-unchained-g1-rfc9380',genesisTime:'1692803367',periodSeconds:'3'};
const GAME=ethers.id('bingo90'),ADMISSION=15000n,DRAW=3000n;
function rules(signer,version='1'){
 const ht=ethers.id(ethers.TypedDataEncoder.from(HEADER).encodeType('Bingo90Header'));
 const t=version==='1'?[ADMISSION,DRAW]:[4000n,30000n,DRAW,8000n,2000n];
 return ethers.keccak256(abi.encode(['bytes32','bytes32','bytes32','bytes32','bytes32','uint64','uint64',...t.map(()=> 'uint64'),'address'],[ethers.id(math.BINGO90_RULES_DESCRIPTOR),ht,Q.chainHash,ethers.keccak256(Q.publicKey),ethers.id(Q.scheme),Q.genesisTime,Q.periodSeconds,...t,signer]));
}
function trustConfig(t){
 must(t?.version==='shansak-bingo90-trust-v1'&&t.gameId===GAME&&t.domain?.chainId===421614&&t.domain?.name==='ShansakGameDispute'&&t.domain?.version==='1','Wrong Bingo trust domain');
 for(const k of ['keeper','witnessSigner','channels','vault','verifier'])addr(t[k]);addr(t.domain.verifyingContract);hex(t.verifierCodeHash,32);
 must(!eq(t.verifierCodeHash,ethers.ZeroHash)&&new Set([t.keeper,t.witnessSigner,t.channels,t.vault,t.verifier,t.domain.verifyingContract].map(a=>a.toLowerCase())).size===6,'Invalid trust pins');
 must((eq(t.rulesHash,rules(t.witnessSigner,'1'))||eq(t.rulesHash,rules(t.witnessSigner,'1.1')))&&Object.keys(Q).every(k=>eq(t.quicknet?.[k],Q[k])),'Wrong pinned rules/Quicknet');
 return t;
}
function verifyHeader(c,p){
 const h=p?.header;
 must(h&&eq(h.rulesHash,c.rulesHash)&&!eq(hex(h.serverCommitment,32),ethers.ZeroHash),'Bad Bingo header');
 const round=uint(h.drandRound,64);must(round>0n&&h.roundId===h.drandRound,'Wrong committed round');
 const beacon=(1692803367n+(round-1n)*3n)*1000n,close=uint(h.betCloseMs,64),start=beacon+DRAW;
 const version=eq(c.rulesHash,rules(c.witnessSigner,'1'))?'1':'1.1',buffer=beacon-close;
 must((version==='1'?buffer===ADMISSION:buffer>=4000n&&buffer<=30000n)&&uint(h.drawStartMs,64)===start,'Invalid signed schedule');
 const financialClose=version==='1'?close:close-8000n,salesClose=close-8000n-(version==='1'?0n:2000n);
 must(math.validBingoMask(1n,h.capacity,h.perAccount)&&h.perAccount<=h.capacity&&Number.isInteger(h.minPlayers)&&Number.isInteger(h.maxPlayers)&&h.minPlayers>=2&&h.minPlayers<=h.maxPlayers&&h.maxPlayers<=h.capacity,'Invalid capacity');
 const price=uint(h.ticketPrice,128);must(price*BigInt(h.capacity)<2n**128n,'Pool amount overflow');math.bingoAvailable(price,h.capacity,h.commissionBps);
 const digest=ethers.TypedDataEncoder.hash(c.domain,HEADER,h);
 must(eq(digest,hex(p.headerHash,32))&&eq(ethers.recoverAddress(digest,hex(p.headerSignature,65)),c.keeper),'Invalid Keeper header signature');
 return {h,digest,round,beacon,close,start,price,financialClose,salesClose,version};
}
function verifySeal(c,v,s,signature){
 must(eq(s.headerHash,v.digest)&&!eq(hex(s.rosterHash,32),ethers.ZeroHash)&&uint(s.sealedAtMs,64)>=v.close&&uint(s.sealedAtMs,64)<v.beacon,'Invalid seal deadline or binding');
 must(eq(ethers.verifyTypedData(c.domain,SEAL,s,hex(signature,65)),c.witnessSigner),'Invalid Witness seal signature');
}
function verifyPoint(round,point){
 hex(point,128);
 const x=BigInt('0x'+point.slice(2,130)),y=BigInt('0x'+point.slice(130));
 const S=bls.G1.ProjectivePoint.fromAffine({x,y}),P=bls.G2.ProjectivePoint.fromHex(ethers.getBytes(Q.publicKey));
 must(!S.equals(bls.G1.ProjectivePoint.ZERO)&&!P.equals(bls.G2.ProjectivePoint.ZERO),'Invalid beacon infinity');
 const canonical=S.toAffine();must(canonical.x===x&&canonical.y===y,'Noncanonical signature point');
 const H=bls.G1.ProjectivePoint.fromAffine(bls.G1.hashToCurve(ethers.getBytes(ethers.sha256(ethers.toBeHex(round,8))),{DST:'BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_'}).toAffine());
 const F=bls.fields.Fp12;must(F.eql(F.mul(bls.pairing(S,bls.G2.ProjectivePoint.BASE),bls.pairing(H,P.negate())),F.ONE),'Invalid beacon signature');
 return ethers.sha256(S.toRawBytes(true));
}
function verifyEvidence(c,v,e){
 must(e&&Array.isArray(e.roster)&&e.roster.length<=v.h.maxPlayers,'Invalid roster size');
 must(eq(ethers.keccak256(hex(e.serverSeed,32)),v.h.serverCommitment),'Invalid seed commitment');
 let admitted=0n,previous=0n;
 for(const r of e.roster){
  const n=BigInt(addr(r.account)),mask=uint(r.cardMask,64);
  must(n>previous&&math.validBingoMask(mask,v.h.capacity,v.h.perAccount)&&(admitted&mask)===0n&&!eq(hex(r.intentHash,32),ethers.ZeroHash)&&!eq(hex(r.acceptanceHash,32),ethers.ZeroHash),'Duplicate/invalid roster entry');
  previous=n;admitted|=mask;
 }
 const rosterHash=ethers.keccak256(abi.encode([ENTRY_ABI+'[]'],[e.roster]));
 verifySeal(c,v,e.seal,e.sealSignature);must(eq(e.seal.rosterHash,rosterHash),'Roster hash mismatch');
 const conflict=e.conflictingSignature!=='0x';
 if(conflict){verifySeal(c,v,e.conflictingSeal,e.conflictingSignature);must(!eq(e.conflictingSeal.rosterHash,rosterHash),'Duplicate conflicting seal');}
 else must(eq(e.conflictingSeal.headerHash,ethers.ZeroHash)&&eq(e.conflictingSeal.rosterHash,ethers.ZeroHash)&&e.conflictingSeal.sealedAtMs==='0','Unexpected conflict payload');
 const tickets=math.bingoCount(admitted),qualified=e.roster.length>=v.h.minPlayers;
 const randomness=qualified?verifyPoint(v.round,e.signaturePoint):ethers.ZeroHash;
 must(qualified||e.signaturePoint==='0x','Cancelled room contains unexpected beacon');
 if(e.randomness!==undefined)must(eq(randomness,hex(e.randomness,32)),'Beacon randomness mismatch');
 const pot=qualified&&!conflict?math.bingoAvailable(v.price,tickets,v.h.commissionBps):0n;
 const draw=qualified&&!conflict?math.bingo90Draw(v.digest,rosterHash,e.serverSeed,randomness):null;
 const winners=draw?math.bingo90Winners(v.digest,admitted,draw):null;
 return {rosterHash,admitted,tickets,qualified,conflict,randomness,pot,draw,winners};
}
function verifyRound(trust,p){
 const c=trustConfig(trust),v=verifyHeader(c,p);
 must(p.version==='shansak-bingo90-round-v1'&&['announced','sealed','finished','recovery_required'].includes(p.status),'Invalid public transcript version/status');
 const base={roundId:String(v.round),headerHash:v.digest,betCloseMs:String(v.close),...(v.version==='1.1'?{salesCloseMs:String(v.salesClose),financialCloseMs:String(v.financialClose)}:{}),beaconReleaseMs:String(v.beacon),drawStartMs:String(v.start)};
 if(p.reveal===null)return {...base,verified:'commitment_only',status:p.status};
 must(p.status==='finished'&&p.reveal,'Reveal outside completed room export');
 const r=verifyEvidence(c,v,p.reveal);
 const result={...base,verified:r.conflict?'conflicting_seal':r.qualified?'shared_outcome':'cancelled',players:p.reveal.roster.length,tickets:r.tickets,admittedMask:String(r.admitted),potWei:String(r.pot),commissionWei:String(r.qualified&&!r.conflict?v.price*BigInt(r.tickets)-r.pot:0n),draw:r.draw,winners:r.winners?{called:r.winners.called,masks:r.winners.masks.map(String),prizes:math.bingo90TierPrizes(r.pot).map(String)}:null,finishedAtMs:String(v.start+BigInt(r.winners?r.winners.called[2]-1:0)*3000n)};
 return result;
}
function verifyHead(trust,head){
 const c=trustConfig(trust),logSeq=uint(head.logSeq,64),logHash=hex(head.logHash,32);
 must(head.backingRequired===true&&eq(ethers.verifyTypedData(c.domain,HEAD,{logSeq,logHash,backingRequired:true},hex(head.headSignature,65)),c.witnessSigner),'Invalid paid Witness head');
 return {logSeq:String(logSeq),logHash,backingRequired:true};
}
function read(file,max=131072){const fs=require('node:fs');must(fs.statSync(file).size<=max,'Oversized JSON input');return JSON.parse(fs.readFileSync(file,'utf8'));}
module.exports={trustConfig,verifyHeader,verifyEvidence,verifyRound,verifyHead,HEADER_ABI,EVIDENCE_ABI,fields,eq,must,uint,hex,addr,read};
if(require.main===module)try{
 const [t,p]=process.argv.slice(2);must(t&&p,'Usage: node verifyBingoRound.cjs TRUST.json ROUND.json');
 let proof=read(p);
 // Support the browser's downloaded common proof separately from history.
 if(proof.mode==='90'&&proof.proof)proof={version:'shansak-bingo90-round-v1',header:proof.header,headerHash:proof.headerHash,headerSignature:proof.headerSignature,status:'finished',reveal:proof.proof};
 console.log(JSON.stringify(verifyRound(read(t),proof),null,2));
}catch(e){console.error('Bingo verification failed:',e.message);process.exitCode=1;}
