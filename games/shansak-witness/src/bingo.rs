//! Bingo90 adapter for the shared Witness binary. Same independently held
//! timing key infrastructure, monotonic clock, bounded ingress and durable
//! hash-chained journal as Crash; distinct domain types, key/socket/journal.
//! No outcome, server seed or beacon is accepted. A Keeper's signed
//! registration authorizes a previously verified canonical financial record;
//! paid mode requires a separately configured private backing checker.
//! Only the checker receives transient private proof material. Never persist
//! it or forward it to public RPC. The offline mode is explicit for tests.
use crate::{clock::{Anchor,Sample}, ingress, journal::{Event,Journal}, protocol::*};
use secp256k1::SecretKey;
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use std::{collections::{BTreeMap,HashMap}, env,fs,io::{Read,Write},
    os::unix::{fs::{FileTypeExt,PermissionsExt},net::{UnixListener,UnixStream}},
    path::PathBuf,sync::mpsc,time::Duration};
const MATH:&str="shansak-bingo90-v1:cards=60;perAccount=6;rows=3;columns=9;rowNumbers=5;singletonLayout=9x8x7;columnAscending;sample=keccak256-reject4;draw=fisher-yates;tiers=20,30,remainder;ties=per-ticket-id-remainder;commission=floor;seal=independent-before-beacon;fault=max;cancel=below-minimum";
const HEADER:&str="Bingo90Header(uint64 roundId,bytes32 rulesHash,bytes32 serverCommitment,uint64 drandRound,uint64 betCloseMs,uint64 drawStartMs,uint128 ticketPrice,uint8 capacity,uint8 perAccount,uint8 minPlayers,uint8 maxPlayers,uint16 commissionBps)";
const SEAL:&str="Bingo90RosterSeal(bytes32 headerHash,bytes32 rosterHash,uint64 sealedAtMs)";
const RECEIPT:&str="Bingo90WitnessAdmission(bytes32 headerHash,address account,bytes32 intentHash,bytes32 acceptanceHash,uint64 cardMask,uint64 registeredAtMs)";
const REGISTER:&str="Bingo90RegisterAuthorization(bytes32 headerHash,address account,bytes32 intentHash,bytes32 acceptanceHash,uint64 cardMask,address playerKey)";
const INTENT:&str="DisputedGameIntent(address account,uint256 generation,uint256 version,uint256 keeperEpoch,uint256 certificateId,bytes32 previousStateDigest,bytes32 gameId,bytes32 rulesHash,bytes32 termsHash,uint256 stake,uint256 maxGrossPayout,bytes32 clientSeed,uint256 nonce,bytes32 clientCommitment,bytes32 serverCommitment,uint256 gameEpoch,uint256 issuedAt,uint256 expiresAt)";
const ACCEPT:&str="DisputedGameAcceptance(bytes32 intentDigest,bytes32 playerSignatureHash,uint256 acceptedAt)";
const CLOSE_BUFFER:u64=15_000;
const DRAW_BUFFER:u64=3_000;
const MIN_SEAL_BUFFER:u64=4_000;
const MAX_SEAL_BUFFER:u64=30_000;
const WITNESS_BUFFER:u64=8_000;
const PURCHASE_GRACE:u64=2_000;
const GENESIS:u64=1692803367;
const PERIOD:u64=3;
const MAX_EVENTS:usize=4096;
const MAX_BINGO_FRAME:usize=65_536;
const BACKING_HEAD:&str="Bingo90VerifiedWitnessHead(uint64 logSeq,bytes32 logHash,bool backingRequired)";

fn required(key:&str)->Result<String>{env::var(key).map_err(|_|format!("missing {key}"))}
fn dec(s:&str)->Result<Hash>{
    if s.is_empty() || s.len()>78 || !s.bytes().all(|c| c.is_ascii_digit()) || (s.len()>1 && s.starts_with('0')) {
        return Err("invalid canonical decimal".into());
    }
    let mut b=[0u8;32];
    for ch in s.bytes(){
        let mut c=(ch-b'0') as u16;
        for x in b.iter_mut().rev(){let v=*x as u16*10+c;*x=v as u8;c=v>>8;}
        if c!=0{return Err("uint256 overflow".into());}
    }
    Ok(b)
}
fn u64s(s:&str)->Result<u64>{dec(s)?;s.parse().map_err(|_|"uint64 overflow".into())}
fn u128s(s:&str)->Result<u128>{dec(s)?;s.parse().map_err(|_|"uint128 overflow".into())}
fn strf<'a>(v:&'a Value,k:&str)->Result<&'a str>{v.get(k).and_then(Value::as_str).ok_or_else(||"invalid signed payload".into())}
fn exactly(v:&Value,n:usize)->Result<()> {
    if v.as_object().map(|o|o.len())!=Some(n){return Err("unexpected signed fields".into());} Ok(())
}
fn nonzero<const N:usize>(s:&str)->Result<[u8;N]>{
    let x=parse(s)?;if x==[0u8;N]{return Err("zero signed value".into());}Ok(x)
}
fn abi_hash(words:&[Hash])->Hash{
    let mut bytes=Vec::with_capacity(words.len()*32);for w in words{bytes.extend_from_slice(w);}hash(bytes)
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct Header {
    round_id:String,rules_hash:String,server_commitment:String,drand_round:String,
    bet_close_ms:String,draw_start_ms:String,ticket_price:String,capacity:u8,per_account:u8,
    min_players:u8,max_players:u8,commission_bps:u16,
}
impl Header{
    fn words(&self)->Result<[Hash;12]>{Ok([
        word(u64s(&self.round_id)?),parse(&self.rules_hash)?,parse(&self.server_commitment)?,
        word(u64s(&self.drand_round)?),word(u64s(&self.bet_close_ms)?),word(u64s(&self.draw_start_ms)?),
        dec(&self.ticket_price)?,word(self.capacity as u64),word(self.per_account as u64),
        word(self.min_players as u64),word(self.max_players as u64),word(self.commission_bps as u64)
    ])}
    fn digest(&self,d:Hash)->Result<Hash>{Ok(typed(d,struct_hash(HEADER,&self.words()?)))}
    fn close(&self)->Result<u64>{u64s(&self.bet_close_ms)}
    fn beacon(&self)->Result<u64>{u64s(&self.drand_round)?.checked_sub(1).and_then(|x|x.checked_mul(PERIOD)).and_then(|x|x.checked_add(GENESIS)).and_then(|x|x.checked_mul(1000)).ok_or("invalid beacon".into())}
    fn bounds(&self,mask:u64)->Result<(u128,u128)>{
        if self.capacity<2 || self.capacity>60 || self.per_account==0 || self.per_account>6 ||
            self.per_account>self.capacity || self.min_players<2 || self.min_players>self.max_players || self.max_players>self.capacity ||
            self.commission_bps>=10_000 || mask==0 || (mask>>self.capacity)!=0 ||
            mask.count_ones()>self.per_account as u32{return Err("invalid Bingo room/mask".into());}
        let price=u128s(&self.ticket_price)?;
        let gross=price.checked_mul(self.capacity as u128).filter(|v|*v>0).ok_or("invalid Bingo room amount")?;
        let fee=(gross/10_000)*self.commission_bps as u128+(gross%10_000)*self.commission_bps as u128/10_000;
        let stake=price*mask.count_ones() as u128;Ok((stake,stake.max(gross-fee)))
    }
    fn terms_hash(&self,sig:&str,mask:u64)->Result<Hash>{
        // abi.encode(Header, bytes, uint64): 12 static header words,
        // bytes offset, mask, then dynamic length and padded 65-byte signature.
        let mut words=self.words()?.to_vec();words.push(word(14*32));words.push(word(mask));
        let mut bytes=Vec::new();for w in words{bytes.extend_from_slice(&w);}
        bytes.extend_from_slice(&word(65));bytes.extend_from_slice(&parse::<65>(sig)?);bytes.extend_from_slice(&[0;31]);
        Ok(hash(bytes))
    }
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct RosterEntry{account:String,intent_hash:String,acceptance_hash:String,card_mask:String}
impl RosterEntry{
    fn words(&self)->Result<[Hash;4]>{Ok([addr(nonzero(&self.account)?),nonzero(&self.intent_hash)?,nonzero(&self.acceptance_hash)?,word(u64s(&self.card_mask)?)])}
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct Registration{
    header_hash:String,card_mask:String,intent:Value,acceptance:Value,player_key:String,
    player_signature:String,keeper_signature:String,registration_signature:String,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct Receipt{account:String,intent_hash:String,acceptance_hash:String,card_mask:String,header_hash:String,registered_at_ms:String,signature:String}
impl Receipt{
    fn entry(&self)->RosterEntry{RosterEntry{account:self.account.clone(),intent_hash:self.intent_hash.clone(),acceptance_hash:self.acceptance_hash.clone(),card_mask:self.card_mask.clone()}}
    fn digest(&self,d:Hash)->Result<Hash>{let w=self.entry().words()?;Ok(typed(d,struct_hash(RECEIPT,&[parse(&self.header_hash)?,w[0],w[1],w[2],w[3],word(u64s(&self.registered_at_ms)?)])))}
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct Seal{header_hash:String,roster_hash:String,sealed_at_ms:String}
impl Seal{
    fn digest(&self,d:Hash)->Result<Hash>{Ok(typed(d,struct_hash(SEAL,&[parse(&self.header_hash)?,parse(&self.roster_hash)?,word(u64s(&self.sealed_at_ms)?)])))}
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(tag="event",rename_all="snake_case",deny_unknown_fields)]
pub enum JournalEvent{
    Announced{header:Header,header_signature:String,anchor:Anchor},
    Registered{registration:Registration,receipt:Receipt,#[serde(default,skip_serializing_if="Option::is_none")] backing:Option<BackingStamp>},
    Sealed{seal:Seal,signature:String},
}

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct BackingStamp{block_number:u64,block_hash:String,checked_at_ms:String}
#[derive(Clone,Copy,PartialEq,Eq)]
enum BingoRevision { V1, V1_1 }
struct Config{domain:Hash,rules:Hash,legacy_rules:Hash,v1_1_rules:Hash,keeper:Address,witness:Address,boot:String,drift:u64,backing_socket:Option<PathBuf>}
fn verify_private_backing(path:&PathBuf,proof:&Value,expected:&RosterEntry,header_hash:Hash)->Result<BackingStamp>{
    // Only a Witness-operator configured private Unix socket is accepted.
    // The caller cannot choose the checker or supply a chain snapshot.
    let mut s=UnixStream::connect(path).map_err(|_|"Bingo backing checker unavailable")?;
    let timeout=Some(Duration::from_millis(4500));
    s.set_read_timeout(timeout).map_err(|_|"Bingo backing checker timeout")?;
    s.set_write_timeout(timeout).map_err(|_|"Bingo backing checker timeout")?;
    let mut frame=serde_json::to_vec(proof).map_err(|_|"Invalid Bingo backing proof")?;
    frame.push(b'\n');
    if frame.len()>MAX_BINGO_FRAME{return Err("Oversized Bingo proof".into());}
    s.write_all(&frame).map_err(|_|"Bingo backing checker write failure")?;
    // Read bounded response until the helper closes its half. Never emit the
    // raw response or proof on errors. The proof is NOT in the journal.
    s.shutdown(std::net::Shutdown::Write).map_err(|_|"Bingo backing checker closed")?;
    let mut reply=Vec::new();
    s.take(4097).read_to_end(&mut reply).map_err(|_|"Bingo backing checker unavailable")?;
    if reply.len()>4096{return Err("Oversized Bingo backing reply".into());}
    let r:Value=serde_json::from_slice(&reply).map_err(|_|"Invalid Bingo backing reply")?;
    let actual=serde_json::from_value::<RosterEntry>(r.get("entry").cloned().ok_or("Missing Bingo backing entry")?).map_err(|_|"Invalid Bingo backing entry")?;
    if r.get("ok").and_then(Value::as_bool)!=Some(true)||
        parse::<32>(strf(&r,"headerHash")?)?!=header_hash||&actual!=expected{
        return Err("Bingo backing binding mismatch".into());
    }
    let stamp:BackingStamp=serde_json::from_value(r.get("backing").cloned().ok_or("Missing Bingo backing stamp")?).map_err(|_|"Invalid Bingo backing stamp")?;
    nonzero::<32>(&stamp.block_hash)?;u64s(&stamp.checked_at_ms)?;
    Ok(stamp)
}
impl Config{
    fn load(key:&SecretKey)->Result<Self>{
        let witness=signer(key);let keeper=nonzero(&required("BINGO_WITNESS_KEEPER_ADDRESS")?)?;
        if keeper==witness || nonzero::<20>(&required("BINGO_WITNESS_SIGNER_ADDRESS")?)?!=witness{return Err("wrong Bingo signer".into());}
        let chain=required("CHAIN_ID")?.parse::<u64>().map_err(|_|"invalid chain")?;
        let common=[hash(MATH),hash(HEADER),
            parse("52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971")?,
            hash(parse::<96>("83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a")?),
            hash("bls-unchained-g1-rfc9380"),word(GENESIS),word(PERIOD)];
        let mut v1=common.to_vec();v1.extend([word(CLOSE_BUFFER),word(DRAW_BUFFER),addr(witness)]);
        let mut v1_1=common.to_vec();v1_1.extend([word(MIN_SEAL_BUFFER),word(MAX_SEAL_BUFFER),word(DRAW_BUFFER),word(WITNESS_BUFFER),word(PURCHASE_GRACE),addr(witness)]);
        let legacy_rules=abi_hash(&v1);let v1_1_rules=abi_hash(&v1_1);
        let rules:Hash=parse(&required("BINGO_WITNESS_RULES_HASH")?)?;
        if rules!=legacy_rules&&rules!=v1_1_rules{return Err("Bingo rules mismatch".into());}
        let boot=fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|e|e.to_string())?.trim().to_owned();
        let backing_socket=match env::var("BINGO_WITNESS_ADMISSION_MODE").as_deref(){
            Ok("offline-test")=>None,
            Ok("verified")|Err(_)=>{
                let p=PathBuf::from(required("BINGO_WITNESS_BACKING_SOCKET")?);
                if !p.is_absolute()||p==PathBuf::from(required("BINGO_WITNESS_SOCKET")?){return Err("Invalid Bingo backing socket".into());}
                Some(p)
            },
            _=>return Err("Invalid Bingo admission mode".into()),
        };
        Ok(Self{domain:domain(chain,nonzero(&required("SHANSAK_GAME_DISPUTE_ADDRESS")?)?),rules,legacy_rules,v1_1_rules,keeper,witness,boot,drift:500,backing_socket})
    }
    fn version(&self,h:&Header)->Result<BingoRevision>{
        let rules=parse::<32>(&h.rules_hash)?;
        if rules==self.legacy_rules{return Ok(BingoRevision::V1);}
        if self.rules==self.v1_1_rules&&rules==self.v1_1_rules{return Ok(BingoRevision::V1_1);}
        Err("unknown Bingo rules version".into())
    }
    fn header(&self,h:&Header,sig:&str)->Result<Hash>{
        h.bounds(1)?;
        let beacon=h.beacon()?;let version=self.version(h)?;
        let buffer=beacon.checked_sub(h.close()?).ok_or("invalid Bingo close")?;
        let valid_buffer=if version==BingoRevision::V1{buffer==CLOSE_BUFFER}else{(MIN_SEAL_BUFFER..=MAX_SEAL_BUFFER).contains(&buffer)&&h.round_id==h.drand_round&&h.close()?>WITNESS_BUFFER+PURCHASE_GRACE};
        if u64s(&h.round_id)?==0 || nonzero::<32>(&h.server_commitment).is_err() ||
            !valid_buffer || beacon.checked_add(DRAW_BUFFER)!=Some(u64s(&h.draw_start_ms)?){
            return Err("invalid Bingo header".into());
        }
        let hd=h.digest(self.domain)?;
        if recover(hd,sig)?!=self.keeper{return Err("wrong Bingo header signer".into());}Ok(hd)
    }
    fn registration(&self,h:&Header,header_sig:&str,r:&Registration)->Result<(RosterEntry,u64)>{
        let hd=self.header(h,header_sig)?;
        if parse::<32>(&r.header_hash)?!=hd{return Err("Bingo header binding mismatch".into());}
        let m=u64s(&r.card_mask)?;let (stake,max)=h.bounds(m)?;
        let i=&r.intent;let a=&r.acceptance;
        exactly(i,18)?;exactly(a,3)?;
        let account=nonzero::<20>(strf(i,"account")?)?;
        let w=[
            addr(account),dec(strf(i,"generation")?)?,dec(strf(i,"version")?)?,dec(strf(i,"keeperEpoch")?)?,
            dec(strf(i,"certificateId")?)?,parse(strf(i,"previousStateDigest")?)?,parse(strf(i,"gameId")?)?,
            parse(strf(i,"rulesHash")?)?,parse(strf(i,"termsHash")?)?,dec(strf(i,"stake")?)?,
            dec(strf(i,"maxGrossPayout")?)?,parse(strf(i,"clientSeed")?)?,dec(strf(i,"nonce")?)?,
            nonzero(strf(i,"clientCommitment")?)?,nonzero(strf(i,"serverCommitment")?)?,
            dec(strf(i,"gameEpoch")?)?,dec(strf(i,"issuedAt")?)?,dec(strf(i,"expiresAt")?)?,
        ];
        let issued=u64s(strf(i,"issuedAt")?)?;let expires=u64s(strf(i,"expiresAt")?)?;
        let accepted=u64s(strf(a,"acceptedAt")?)?;
        let at_ms=accepted.checked_mul(1000).ok_or("Bingo acceptance overflow")?;
        let financial_close=if self.version(h)?==BingoRevision::V1{h.close()?}else{h.close()?.checked_sub(WITNESS_BUFFER).ok_or("invalid financial close")?};
        if w[6]!=hash("bingo90") || w[7]!=parse::<32>(&h.rules_hash)? || w[8]!=h.terms_hash(header_sig,m)? ||
            u128s(strf(i,"stake")?)?!=stake || u128s(strf(i,"maxGrossPayout")?)?!=max ||
            w[14]!=parse(&h.server_commitment)? || w[1]==[0;32] || w[2]==[0;32] || w[3]==[0;32] ||
            w[4]==[0;32] || w[15]==[0;32] || u64s(strf(i,"nonce")?)?>u32::MAX as u64 ||
            issued>accepted || accepted>expires || expires<=issued || expires-issued>600 || at_ms>=financial_close{
            return Err("invalid Bingo financial intent".into());
        }
        let ih=typed(self.domain,struct_hash(INTENT,&w));
        let player=nonzero::<20>(&r.player_key)?;
        if player==self.keeper || player==self.witness || recover(ih,&r.player_signature)?!=player ||
            parse::<32>(strf(a,"intentDigest")?)?!=ih ||
            parse::<32>(strf(a,"playerSignatureHash")?)?!=hash(parse::<65>(&r.player_signature)?){
            return Err("invalid Bingo player acceptance".into());
        }
        let ah=typed(self.domain,struct_hash(ACCEPT,&[ih,parse(strf(a,"playerSignatureHash")?)?,word(accepted)]));
        if recover(ah,&r.keeper_signature)?!=self.keeper || recover(typed(self.domain,struct_hash(REGISTER,&[hd,addr(account),ih,ah,word(m),addr(player)])),&r.registration_signature)?!=self.keeper {
            return Err("invalid Bingo keeper admission".into());
        }
        Ok((RosterEntry{account:hexstr(account),intent_hash:hexstr(ih),acceptance_hash:hexstr(ah),card_mask:m.to_string()},at_ms))
    }
}
struct Room{header:Header,header_signature:String,anchor:Anchor,entries:BTreeMap<Address,(Registration,Receipt)>,used:u64,sealed:Option<(Seal,String)>}
impl Room{
    fn roster(&self)->Vec<RosterEntry>{self.entries.values().map(|(_,r)|r.entry()).collect()}
    fn roster_hash(&self)->Result<Hash>{
        let entries=self.roster();let mut words=vec![word(32),word(entries.len() as u64)];
        for r in entries{words.extend_from_slice(&r.words()?);}
        Ok(abi_hash(&words))
    }
    fn check_entry(&self,c:&Config,r:&Registration,receipt:&Receipt)->Result<Address>{
        let (entry,accepted)=c.registration(&self.header,&self.header_signature,r)?;
        let account=parse::<20>(&entry.account)?;let m=u64s(&entry.card_mask)?;let at=u64s(&receipt.registered_at_ms)?;
        if receipt.entry()!=entry || parse::<32>(&receipt.header_hash)?!=self.header.digest(c.domain)? ||
            self.sealed.is_some() || self.entries.len()>=self.header.max_players as usize || self.entries.contains_key(&account) || (self.used&m)!=0 ||
            at<accepted || at<self.anchor.wall_ms || at>=self.header.close()? ||
            recover(receipt.digest(c.domain)?,&receipt.signature)?!=c.witness {
            return Err("invalid or overlapping Bingo registration".into());
        }
        Ok(account)
    }
    fn check_seal(&self,c:&Config,seal:&Seal,signature:&str)->Result<()>{
        let at=u64s(&seal.sealed_at_ms)?;
        if self.sealed.is_some() || parse::<32>(&seal.header_hash)?!=self.header.digest(c.domain)? ||
            parse::<32>(&seal.roster_hash)?!=self.roster_hash()? || at<self.header.close()? || at>=self.header.beacon()? ||
            recover(seal.digest(c.domain)?,signature)?!=c.witness{return Err("invalid Bingo seal".into());}
        Ok(())
    }
}
fn restore(c:&Config,rooms:&mut HashMap<Hash,Room>,record:&JournalEvent)->Result<()>{
    match record{
        JournalEvent::Announced{header,header_signature,anchor}=>{
            let hd=c.header(header,header_signature)?;
            if rooms.len()>=MAX_EVENTS || rooms.contains_key(&hd) || anchor.wall_ms>=header.close()? ||
                rooms.values().any(|r|r.header.round_id==header.round_id||r.header.drand_round==header.drand_round){
                return Err("conflicting Bingo announcement".into());
            }
            rooms.insert(hd,Room{header:header.clone(),header_signature:header_signature.clone(),anchor:anchor.clone(),entries:BTreeMap::new(),used:0,sealed:None});
        }
        JournalEvent::Registered{registration,receipt,backing}=>{
            if c.backing_socket.is_some()!=backing.is_some(){return Err("Bingo journal backing mode mismatch".into());}
            if let Some(b)=backing{
                nonzero::<32>(&b.block_hash)?;
                if u64s(&b.checked_at_ms)?>u64s(&receipt.registered_at_ms)?.saturating_add(c.drift){return Err("Bingo backing timestamp mismatch".into());}
            }
            // One signed transition per account/generation/version across rooms.
            for room in rooms.values(){
                if let Some((old,_))=room.entries.get(&parse::<20>(strf(&registration.intent,"account")?)?){
                    let old_gen=dec(strf(&old.intent,"generation")?)?;let gen=dec(strf(&registration.intent,"generation")?)?;
                    let old_v=dec(strf(&old.intent,"version")?)?;let v=dec(strf(&registration.intent,"version")?)?;
                    if gen<old_gen || (gen==old_gen && v<=old_v){return Err("Bingo financial version replay".into());}
                }
            }
            let room=rooms.get_mut(&parse::<32>(&registration.header_hash)?).ok_or("unknown Bingo round")?;
            let account=room.check_entry(c,registration,receipt)?;
            room.used|=u64s(&receipt.card_mask)?;
            room.entries.insert(account,(registration.clone(),receipt.clone()));
        }
        JournalEvent::Sealed{seal,signature}=>{
            let room=rooms.get_mut(&parse::<32>(&seal.header_hash)?).ok_or("unknown Bingo round")?;
            room.check_seal(c,seal,signature)?;
            room.sealed=Some((seal.clone(),signature.clone()));
        }
    }Ok(())
}
#[derive(Deserialize)]
#[serde(tag="op",rename_all="snake_case",deny_unknown_fields)]
enum Command{
    Status,
    Announce{header:Header,#[serde(rename="headerSignature")]header_signature:String},
    Register{registration:Registration,#[serde(rename="backingProof",default)]backing_proof:Option<Value>},
    Seal{#[serde(rename="headerHash")]header_hash:String},
}
struct Service{config:Config,key:SecretKey,journal:Journal,rooms:HashMap<Hash,Room>}
impl Service{
    fn persist(&mut self,record:JournalEvent)->Result<()>{
        restore(&self.config,&mut self.rooms,&record)?;
        if let Err(e)=self.journal.append(Event::Bingo{record}){self.journal.poisoned=true;return Err(e);}
        // No receipt or seal leaves the process before durable storage.
        self.journal.commit()
    }
    fn handle(&mut self,cmd:Command,sample:&Sample)->Result<Value>{
        let c=&self.config;
        match cmd{
            Command::Status=>{
                let head=typed(c.domain,struct_hash(BACKING_HEAD,&[word(self.journal.seq),self.journal.head,word(c.backing_socket.is_some() as u64)]));
                Ok(json!({"ok":true,"mode":"90","witnessSigner":hexstr(c.witness),"rulesHash":hexstr(c.rules),
                    "logSeq":self.journal.seq.to_string(),"logHash":hexstr(self.journal.head),"backingRequired":c.backing_socket.is_some(),"headSignature":sign(&self.key,head)}))
            }
            Command::Announce{header,header_signature}=>{
                let hd=c.header(&header,&header_signature)?;
                if let Some(room)=self.rooms.get(&hd){
                    if room.header!=header || room.header_signature!=header_signature{return Err("conflicting Bingo announcement".into());}
                    return Ok(json!({"ok":true,"headerHash":hexstr(hd),"duplicate":true}));
                }
                if parse::<32>(&header.rules_hash)?!=c.rules{return Err("inactive Bingo announcement rules".into());}
                let fresh=Sample::now()?;
                let anchor=Anchor::new(&c.boot,sample);
                let time=anchor.time(&c.boot,&fresh,c.drift)?;
                if time>=header.close()? || header.close()?-time>120_000 ||
                    self.rooms.values().any(|r|r.sealed.is_none()&&r.header.beacon().map(|x|x>time).unwrap_or(true)){
                    return Err("Bingo announcement window unavailable".into());
                }
                self.persist(JournalEvent::Announced{header,header_signature,anchor})?;
                Ok(json!({"ok":true,"headerHash":hexstr(hd),"duplicate":false}))
            }
            Command::Register{registration,backing_proof}=>{
                let hd=parse::<32>(&registration.header_hash)?;
                let room=self.rooms.get(&hd).ok_or("unknown Bingo announcement")?;
                let (entry,accepted)=c.registration(&room.header,&room.header_signature,&registration)?;
                let account=parse::<20>(&entry.account)?;
                if let Some((old,receipt))=room.entries.get(&account){
                    if old!=&registration{return Err("conflicting Bingo account registration".into());}
                    return Ok(json!({"ok":true,"receipt":receipt,"duplicate":true}));
                }
                if parse::<32>(&room.header.rules_hash)?!=c.rules{return Err("inactive Bingo registration rules".into());}
                // Reject full/overlapping rooms before expensive independent backing RPC.
                // Exact duplicate receipts above remain recoverable even when full.
                if room.sealed.is_some() || room.entries.len()>=room.header.max_players as usize ||
                    (room.used & u64s(&entry.card_mask)?)!=0{return Err("Bingo room full or ticket unavailable".into());}
                let observed=room.anchor.time(&c.boot,sample,c.drift)?;
                let fresh=room.anchor.time(&c.boot,&Sample::now()?,c.drift)?;
                if fresh>=room.header.close()? || observed>=room.header.close()? || observed<accepted{return Err("Bingo registration closed".into());}
                let backing=if let Some(path)=&c.backing_socket{
                    let proof=backing_proof.as_ref().ok_or("Paid Bingo requires backing proof")?;
                    Some(verify_private_backing(path,proof,&entry,hd)?)
                }else{
                    if backing_proof.is_some(){return Err("Offline-test Bingo does not receive private proofs".into());}
                    None
                };
                // Verification must finish BEFORE close. Do not backdate a
                // reservation to the initial socket arrival.
                let verified=room.anchor.time(&c.boot,&Sample::now()?,c.drift)?;
                if verified>=room.header.close()?{return Err("Bingo backing verification exceeded cutoff".into());}
                if let Some(b)=&backing{
                    let at=u64s(&b.checked_at_ms)?;
                    if at<accepted||at>verified.saturating_add(c.drift)||verified>at.saturating_add(5000){return Err("Bingo backing freshness mismatch".into());}
                }
                let mut receipt=Receipt{account:entry.account,intent_hash:entry.intent_hash,acceptance_hash:entry.acceptance_hash,card_mask:entry.card_mask,header_hash:hexstr(hd),registered_at_ms:verified.to_string(),signature:String::new()};
                receipt.signature=sign(&self.key,receipt.digest(c.domain)?);
                room.check_entry(c,&registration,&receipt)?;
                self.persist(JournalEvent::Registered{registration,receipt:receipt.clone(),backing})?;
                Ok(json!({"ok":true,"receipt":receipt,"duplicate":false}))
            }
            Command::Seal{header_hash}=>{
                let hd=parse::<32>(&header_hash)?;
                let room=self.rooms.get(&hd).ok_or("unknown Bingo round")?;
                let roster=room.roster();
                if let Some((seal,signature))=&room.sealed {
                    return Ok(json!({"ok":true,"roster":roster,"seal":seal,"signature":signature,"duplicate":true}));
                }
                let observed=room.anchor.time(&c.boot,&Sample::now()?,c.drift)?;
                if observed<room.header.close()? || observed.checked_add(c.drift).ok_or("seal time overflow")?>=room.header.beacon()?{
                    return Err("Bingo pre-beacon seal window closed".into());
                }
                let seal=Seal{header_hash:hexstr(hd),roster_hash:hexstr(room.roster_hash()?),sealed_at_ms:observed.to_string()};
                let signature=sign(&self.key,seal.digest(c.domain)?);
                self.persist(JournalEvent::Sealed{seal:seal.clone(),signature:signature.clone()})?;
                Ok(json!({"ok":true,"roster":roster,"seal":seal,"signature":signature,"duplicate":false}))
            }
        }
    }
}
pub fn run()->Result<()>{
    let raw=fs::read_to_string(required("BINGO_WITNESS_KEY_FILE")?).map_err(|e|e.to_string())?;
    let key=SecretKey::from_slice(&parse::<32>(raw.trim())?).map_err(|_|"invalid Bingo Witness key")?;
    if env::args().nth(2).as_deref()==Some("address"){println!("{}",hexstr(signer(&key)));return Ok(());}
    let config=Config::load(&key)?;
    let socket=PathBuf::from(required("BINGO_WITNESS_SOCKET")?);
    let path=PathBuf::from(required("BINGO_WITNESS_JOURNAL")?);
    if env::var("CRASH_WITNESS_SOCKET").ok().map(PathBuf::from).as_ref()==Some(&socket) ||
        env::var("CRASH_WITNESS_JOURNAL").ok().map(PathBuf::from).as_ref()==Some(&path){
        return Err("Bingo requires separate socket and journal".into());
    }
    let mut rooms=HashMap::new();
    let journal=Journal::open(&path,|r|match &r.event{
        Event::Bingo{record}=>restore(&config,&mut rooms,record),_=>Err("Crash record in Bingo journal".into()),
    })?;
    if let Ok(meta)=fs::symlink_metadata(&socket){
        if !meta.file_type().is_socket()||UnixStream::connect(&socket).is_ok(){return Err("Bingo socket unavailable".into());}
        fs::remove_file(&socket).map_err(|e|e.to_string())?;
    }
    unsafe{libc::umask(0o077);}
    let listener=UnixListener::bind(&socket).map_err(|e|e.to_string())?;
    let mode=match env::var("BINGO_WITNESS_SOCKET_MODE").as_deref(){Ok("0660")=>0o660,Ok("0600")|Err(_)=>0o600,_=>return Err("invalid Bingo socket mode".into())};
    fs::set_permissions(&socket,fs::Permissions::from_mode(mode)).map_err(|e|e.to_string())?;
    let (tx,rx)=mpsc::sync_channel(ingress::QUEUE_CAPACITY);
    std::thread::Builder::new().name("bingo-witness-ingress".into()).spawn(move||{if let Err(e)=ingress::run_with_limit(listener,tx,MAX_BINGO_FRAME){eprintln!("Bingo ingress: {e}");}}).map_err(|e|e.to_string())?;
    let mut service=Service{config,key,journal,rooms};
    eprintln!("Shansak Witness / Bingo90 listening");
    for work in rx{
        let mut stream=work.stream;
        let reply=match serde_json::from_slice::<Command>(&work.frame){
            Ok(command)=>service.handle(command,&work.sample),Err(_)=>Err("invalid Bingo command".into())
        };
        if service.journal.poisoned{return Err("Bingo journal durability failure".into());}
        // An append error must never allow later requests to see uncommitted
        // in-memory registrations. Commit before every successful response.
        service.journal.commit()?;
        let value=reply.unwrap_or_else(|_|json!({"ok":false,"error":"Bingo Witness rejected request"}));
        let mut bytes=serde_json::to_vec(&value).map_err(|e|e.to_string())?;bytes.push(b'\n');
        if bytes.len()>MAX_BINGO_FRAME{return Err("oversized Bingo Witness response".into());}
        let _=stream.set_nonblocking(false).and_then(|_|stream.set_write_timeout(Some(Duration::from_millis(100)))).and_then(|_|stream.write_all(&bytes));
    }
    Err("Bingo ingress stopped".into())
}
