'use strict';
// Synthetic fixture keys and a recorded authentic public Quicknet signature.
// No live service or player data.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {ethers}=require('ethers');
const {bls12_381:bls}=require('@noble/curves/bls12-381');
const math=require('../transparency/bingoMath.cjs');
const {verifyRound,verifyHead,fields}=require('../transparency/verifyBingoRound.cjs');
const watcher=require('../transparency/bingoRoundWatcher.cjs');
const keeper=new ethers.Wallet('0x'+'11'.repeat(32)),witness=new ethers.Wallet('0x'+'33'.repeat(32));
const addr=s=>'0x'+s.repeat(20),abi=ethers.AbiCoder.defaultAbiCoder();
const domain={name:'ShansakGameDispute',version:'1',chainId:421614,verifyingContract:addr('44')};
const q={chainHash:'0x52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971',publicKey:'0x83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a',scheme:'bls-unchained-g1-rfc9380',genesisTime:'1692803367',periodSeconds:'3'};
const round='34721976',release=(BigInt(q.genesisTime)+(BigInt(round)-1n)*3n)*1000n;
const HEADER={Bingo90Header:fields('uint64 roundId,bytes32 rulesHash,bytes32 serverCommitment,uint64 drandRound,uint64 betCloseMs,uint64 drawStartMs,uint128 ticketPrice,uint8 capacity,uint8 perAccount,uint8 minPlayers,uint8 maxPlayers,uint16 commissionBps')};
const SEAL={Bingo90RosterSeal:fields('bytes32 headerHash,bytes32 rosterHash,uint64 sealedAtMs')};
const HEAD={Bingo90VerifiedWitnessHead:fields('uint64 logSeq,bytes32 logHash,bool backingRequired')};
const entry='tuple(address account,bytes32 intentHash,bytes32 acceptanceHash,uint64 cardMask)';
const signature='0xaebb04bf046b79b17929bbcdd5dc76f170532565f1988746733f5bd20ed7c3477b00bf395cb423c7306414dfa9f7fdcf';
const pt=bls.G1.ProjectivePoint.fromHex(ethers.getBytes(signature)).toAffine(),pad=n=>n.toString(16).padStart(128,'0');
const point='0x'+pad(pt.x)+pad(pt.y),randomness=ethers.sha256(signature);
async function fixture(version,players){
 const timing=version==='1'?[15000n,3000n]:[4000n,30000n,3000n,8000n,2000n];
 const ht=ethers.id(ethers.TypedDataEncoder.from(HEADER).encodeType('Bingo90Header'));
 const rulesHash=ethers.keccak256(abi.encode(['bytes32','bytes32','bytes32','bytes32','bytes32','uint64','uint64',...timing.map(()=> 'uint64'),'address'],[ethers.id(math.BINGO90_RULES_DESCRIPTOR),ht,q.chainHash,ethers.keccak256(q.publicKey),ethers.id(q.scheme),q.genesisTime,q.periodSeconds,...timing,witness.address]));
 const trust={version:'shansak-bingo90-trust-v1',gameId:ethers.id('bingo90'),domain,keeper:keeper.address,witnessSigner:witness.address,channels:addr('55'),vault:addr('66'),verifier:addr('77'),verifierCodeHash:ethers.id('synthetic runtime hash'),rulesHash,quicknet:q};
 const seed=ethers.id('synthetic Bingo seed'),close=release-(version==='1'?15000n:5000n);
 const header={roundId:round,drandRound:round,rulesHash,serverCommitment:ethers.keccak256(seed),betCloseMs:String(close),drawStartMs:String(release+3000n),ticketPrice:String(ethers.parseEther('0.1')),capacity:60,perAccount:6,minPlayers:2,maxPlayers:25,commissionBps:400};
 const headerHash=ethers.TypedDataEncoder.hash(domain,HEADER,header),headerSignature=await keeper.signTypedData(domain,HEADER,header);
 const roster=[{account:addr('aa'),intentHash:ethers.id('synthetic A intent'),acceptanceHash:ethers.id('synthetic A acceptance'),cardMask:'7'},{account:addr('bb'),intentHash:ethers.id('synthetic B intent'),acceptanceHash:ethers.id('synthetic B acceptance'),cardMask:'56'}].slice(0,players);
 const seal={headerHash,rosterHash:ethers.keccak256(abi.encode([entry+'[]'],[roster])),sealedAtMs:String(close+1n)};
 const reveal={roster,seal,sealSignature:await witness.signTypedData(domain,SEAL,seal),signaturePoint:players>=2?point:'0x',randomness:players>=2?randomness:ethers.ZeroHash,conflictingSeal:{headerHash:ethers.ZeroHash,rosterHash:ethers.ZeroHash,sealedAtMs:'0'},conflictingSignature:'0x',serverSeed:seed};
 return {trust,proof:{version:'shansak-bingo90-round-v1',header,headerHash,headerSignature,status:'finished',reveal}};
}
test('legacy and current Bingo trust verify signed draws, and a one-player room cancels without a beacon',async()=>{
 for(const version of ['1','1.1']){
  const {trust,proof}=await fixture(version,2),v=verifyRound(trust,proof);
  assert.equal(v.verified,'shared_outcome');
  assert.equal(v.tickets,6);assert.equal(v.potWei,'576000000000000000');assert.equal(v.commissionWei,'24000000000000000');
  const state=watcher.init(trust);
  const commitment={...proof,status:'announced',reveal:null};
  assert.equal(verifyRound(trust,commitment).verified,'commitment_only');
  watcher.observeRound(state,trust,commitment,Number(proof.header.betCloseMs)-1);
  watcher.observeRound(state,trust,proof,Number(v.finishedAtMs)+1);
  assert.throws(()=>verifyRound(trust,{...proof,reveal:{...proof.reveal,serverSeed:ethers.ZeroHash}}),/seed commitment/);
  const h={logSeq:'1',logHash:ethers.id('synthetic durable head'),backingRequired:true};
  assert.equal(verifyHead(trust,{...h,headSignature:await witness.signTypedData(domain,HEAD,h)}).backingRequired,true);
 }
 const {trust,proof}=await fixture('1.1',1),v=verifyRound(trust,proof);
 assert.equal(v.verified,'cancelled');assert.equal(v.draw,null);assert.equal(v.potWei,'0');assert.equal(v.commissionWei,'0');
 assert.throws(()=>verifyRound(trust,{...proof,reveal:{...proof.reveal,signaturePoint:point}}),/unexpected beacon/);
});
