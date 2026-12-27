/** Canonical, side-effect-free 90-ball variant. Use exact integer amounts.
 * Other variants can implement the same card/draw/winner surface; financial
 * and witness admission do not depend on the frontend presentation.
 */
'use strict';
const {ethers}=require('ethers');

const MAX_BINGO_CARDS=60;
const BINGO90_RULES_DESCRIPTOR='shansak-bingo90-v1:cards=60;perAccount=6;rows=3;columns=9;rowNumbers=5;singletonLayout=9x8x7;columnAscending;sample=keccak256-reject4;draw=fisher-yates;tiers=20,30,remainder;ties=per-ticket-id-remainder;commission=floor;seal=independent-before-beacon;fault=max;cancel=below-minimum';
const MAX_BINGO_PER_ACCOUNT=6;
const BINGO90_CARD_MASK=(1n<<60n)-1n;
const U256=(1n<<256n)-1n;
const U128=(1n<<128n)-1n;
const CARD_TAG=ethers.id('SHANSAK_BINGO90_CARD_V1');
const LAYOUT_TAG=ethers.id('SHANSAK_BINGO90_LAYOUT_V1');
const DRAW_TAG=ethers.id('SHANSAK_BINGO90_DRAW_V1');
function bingoMust(ok,message) {if(!ok)throw Error(message);}
function bingoSample(seed,step,n){
 bingoMust(ethers.isHexString(seed,32)&&Number.isInteger(step)&&step>=0&&step<=0xffffffff&&Number.isInteger(n)&&n>=1&&n<=504,'Invalid Bingo sample');
 const m=BigInt(n),limit=U256-U256%m;
 for(let retry=0;retry<4;retry++){
  const v=BigInt(ethers.solidityPackedKeccak256(['bytes32','uint32','uint8'],[seed,step,retry]));
  if(v<limit)return Number(v%m);
 }
 throw Error('Bingo rejection bound exceeded');
}
function bingoCount(bits){
 bingoMust(bits>=0n&&bits<=BINGO90_CARD_MASK,'Invalid Bingo mask');
 let n=0;for(;bits;bits&=bits-1n)n++;return n;
}
function validBingoMask(mask,capacity,perAccount){
 return Number.isInteger(capacity)&&capacity>=2&&capacity<=MAX_BINGO_CARDS&&
  Number.isInteger(perAccount)&&perAccount>=1&&perAccount<=MAX_BINGO_PER_ACCOUNT&&
  mask>0n&&(mask>>BigInt(capacity))===0n&&bingoCount(mask)<=perAccount;
}
function bingoAvailable(price,cards,commissionBps){
 bingoMust(price>0n&&price<=U128&&Number.isInteger(cards)&&cards>=1&&cards<=MAX_BINGO_CARDS&&
  Number.isInteger(commissionBps)&&commissionBps>=0&&commissionBps<10000,'Invalid Bingo pool');
 const gross=price*BigInt(cards);
 return gross-gross*BigInt(commissionBps)/10000n;
}
function bingo90Card(headerHash,ticketId){
 bingoMust(ethers.isHexString(headerHash,32)&&Number.isInteger(ticketId)&&ticketId>=0&&ticketId<MAX_BINGO_CARDS,'Invalid Bingo ticket');
 const seed=ethers.solidityPackedKeccak256(['bytes32','bytes32','uint8'],[CARD_TAG,headerHash,ticketId]);
 const layout=ethers.solidityPackedKeccak256(['bytes32','bytes32'],[LAYOUT_TAG,headerHash]);
 let code=(bingoSample(layout,0,504)+ticketId)%504;
 const rows=Array(9).fill(0),unused=Array.from({length:9},(_,i)=>i);
 const grid=Array(27).fill(0);
 for(let r=0;r<3;r++){
  const [c]=unused.splice(code%(9-r),1);code=Math.floor(code/(9-r));rows[c]=1<<r;
 }
 for(let i=0;i<6;i++){
  const [c]=unused.splice(bingoSample(seed,i,6-i),1);
  rows[c]=i<2?3:i<4?5:6;
 }
 for(let col=0;col<9;col++){
  const first=col===0?1:10*col,size=col===0?9:col===8?11:10;
  let a=bingoSample(seed,10+2*col,size),b=0;
  if(bingoCount(BigInt(rows[col]))===2){
   b=bingoSample(seed,11+2*col,size-1);if(b>=a)b++;
   if(b<a)[a,b]=[b,a];
  }
  let placed=false;
  for(let row=0;row<3;row++){
   if((rows[col]&(1<<row))!==0){grid[row*9+col]=first+(placed?b:a);placed=true;}
  }
 }
 return grid;
}
function bingo90Draw(headerHash,rosterHash,seed,randomness){
 for(const value of [headerHash,rosterHash,seed,randomness])bingoMust(ethers.isHexString(value,32),'Invalid Bingo draw input');
 const s=ethers.solidityPackedKeccak256(['bytes32','bytes32','bytes32','bytes32','bytes32'],[DRAW_TAG,headerHash,rosterHash,seed,randomness]);
 const balls=Array.from({length:90},(_,i)=>i+1);
 for(let i=89;i>0;i--){const j=bingoSample(s,i,i+1);[balls[i],balls[j]]=[balls[j],balls[i]];}
 return balls;
}
function bingo90Winners(headerHash,admitted,balls){
 bingoMust(admitted>0n&&admitted<=BINGO90_CARD_MASK&&balls.length===90,'Invalid Bingo draw/roster');
 const ranks=Array(91).fill(0);
 for(let i=0;i<90;i++){const b=balls[i];bingoMust(Number.isInteger(b)&&b>=1&&b<=90&&ranks[b]===0,'Invalid Bingo ball');ranks[b]=i+1;}
 const called=[91,91,91],masks=[0n,0n,0n];
 for(let id=0;id<MAX_BINGO_CARDS;id++){
  const bit=1n<<BigInt(id);if((admitted&bit)===0n)continue;
  const grid=bingo90Card(headerHash,id);
  const hits=[0,1,2].map(r=>Math.max(...grid.slice(r*9,r*9+9).map(n=>ranks[n]))).sort((a,b)=>a-b);
  for(let tier=0;tier<3;tier++){
   if(hits[tier]<called[tier]){called[tier]=hits[tier];masks[tier]=bit;}
   else if(hits[tier]===called[tier])masks[tier]=masks[tier]|bit;
  }
 }
 return {called,masks};
}
function bingo90TierPrizes(pot){
 bingoMust(pot>=0n&&pot<=U128,'Invalid Bingo prize pool');
 const first=pot*20n/100n,second=pot*30n/100n;return [first,second,pot-first-second];
}
function bingo90Award(pot,masks,owned){
 bingoMust(masks.length===3&&owned>=0n&&owned<=BINGO90_CARD_MASK,'Invalid Bingo winners');
 let total=0n;
 const prizes=bingo90TierPrizes(pot);
 for(let tier=0;tier<3;tier++){
  const mask=masks[tier],n=BigInt(bingoCount(mask));
  bingoMust(n!==0n,'No Bingo tier winner');
  const each=prizes[tier]/n;let remainder=prizes[tier]%n;
  for(let id=0;id<MAX_BINGO_CARDS;id++){
   const bit=1n<<BigInt(id);
   if((mask&bit)===0n)continue;
   if((owned&bit)!==0n)total+=each+(remainder>0n?1n:0n);
   if(remainder>0n)remainder--;
  }
 }
 return total;
}

module.exports={BINGO90_RULES_DESCRIPTOR,validBingoMask,bingoCount,bingoAvailable,bingo90Card,bingo90Draw,bingo90Winners,bingo90TierPrizes,bingo90Award};
