<?php
declare(strict_types=1);
// Public source: only hash of a randomly generated administrator access code.
const ADMIN_HASH = "7f67c991e0c5d84f020c5dcb3bdd5e2bee60827ba54ed999f4b75bfa698aaba9";
const PREFIX = "<?php http_response_code(404); exit; __halt_compiler(); ?>\n";
$local = PHP_SAPI === 'cli-server';
if (!$local && (strtolower($_SERVER['HTTP_HOST'] ?? '') !== 'apps.noto.studio' || empty($_SERVER['HTTPS']) || $_SERVER['HTTPS'] === 'off')) {http_response_code(403); exit('Use https://apps.noto.studio/portal.php');}
$uiNonce=base64_encode(random_bytes(24));
header('Cache-Control: no-store, private'); header('X-Robots-Tag: noindex, nofollow'); header('X-Content-Type-Options: nosniff'); header('Referrer-Policy: no-referrer'); header("Content-Security-Policy: default-src 'none'; script-src 'nonce-{$uiNonce}'; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
ini_set('display_errors','0'); ini_set('session.use_strict_mode','1'); ini_set('session.use_only_cookies','1');
session_name('NOTOPILOT'); session_set_cookie_params(['lifetime'=>0,'path'=>'/','secure'=>!$local,'httponly'=>true,'samesite'=>'Strict']); session_start();
if (isset($_SESSION['last']) && time()-$_SESSION['last']>1800) {$_SESSION=[];session_regenerate_id(true);} $_SESSION['last']=time();
$_SESSION['csrf'] ??= bin2hex(random_bytes(32));
function e($s): string {return htmlspecialchars((string)$s, ENT_QUOTES|ENT_SUBSTITUTE, 'UTF-8');}
function field(string $n): string {return is_string($_POST[$n]??null)?trim($_POST[$n]):'';}
function fail(string $m,int $c=400): never {http_response_code($c);exit($m);}
function token(int $n=24): string {return strtoupper(bin2hex(random_bytes($n)));}
function fresh(): array {return ['clients'=>[], 'licenses'=>[], 'orders'=>[], 'products'=>['snap'=>99,'sync'=>199,'zip'=>29,'pdf'=>129,'cad'=>299,'project'=>null]];}
function store(callable $fn, bool $write=false): mixed {
    // Test records only. PHP guard in every data file; no plaintext or personal information in public repo.
    $dir=__DIR__.'/.noto-pilot';
    if(!is_dir($dir) && !@mkdir($dir,0700) && !is_dir($dir)) throw new RuntimeException('Storage unavailable');
    if(is_link($dir)) throw new RuntimeException('Storage unavailable');
    $deny=$dir.'/.htaccess'; if(!is_file($deny) && @file_put_contents($deny,"Require all denied\nOptions -Indexes\n",LOCK_EX)===false) throw new RuntimeException('Storage unavailable');
    $lock=fopen($dir.'/lock.php','c+'); if(!$lock) throw new RuntimeException('Storage unavailable');
    if(!flock($lock,LOCK_EX)){fclose($lock);throw new RuntimeException('Storage unavailable');}
    try {
        $file=$dir.'/records.php'; $d=fresh();
        if(is_file($file)){$raw=file_get_contents($file);if($raw===false||!str_starts_with($raw,PREFIX))throw new RuntimeException('Invalid storage');$d=json_decode(substr($raw,strlen(PREFIX)),true,512,JSON_THROW_ON_ERROR);}
        $out=$fn($d);
        if($write){$tmp=$dir.'/tmp-'.bin2hex(random_bytes(10)).'.php';$payload=PREFIX.json_encode($d,JSON_THROW_ON_ERROR);if(file_put_contents($tmp,$payload,LOCK_EX)!==strlen($payload)||!chmod($tmp,0600)||!rename($tmp,$file)){@unlink($tmp);throw new RuntimeException('Write failed');}}
        return $out;
    } finally {flock($lock,LOCK_UN);fclose($lock);}
}
function issue(array &$d,string $client): string {
    if(!isset($d['clients'][$client])) throw new DomainException('Unknown test account.');
    foreach($d['licenses'] as $l)if($l['client']===$client && $l['status']==='active')return $l['key'];
    if(count($d['licenses'])>=500)throw new DomainException('Pilot limit reached.');
    $key='NOTO-TEST-ZIP-'.token(20);$id=token(8);$order=token(8);$now=gmdate('Y-m-d H:i:s').' UTC';
    $d['licenses'][$id]=['key'=>$key,'client'=>$client,'status'=>'active','created'=>$now,'order'=>$order];
    $d['orders'][$order]=['client'=>$client,'created'=>$now,'product'=>'zip','amount'=>0,'source'=>'pilot']; return $key;
}

function initSigner(array &$d): void {
    if(isset($d['signer'])) { if(!isset($d['signer']['private'],$d['signer']['public'])) throw new RuntimeException('Invalid signer'); return; }
    $k=openssl_pkey_new(['private_key_bits'=>2048,'private_key_type'=>OPENSSL_KEYTYPE_RSA]);
    if(!$k || !openssl_pkey_export($k,$private)) throw new RuntimeException('Signer initialization failed');
    $details=openssl_pkey_get_details($k); if(!$details || !isset($details['key'])) throw new RuntimeException('Signer initialization failed');
    $d['signer']=['private'=>$private,'public'=>$details['key']];
}
function jsonOut(array $data,int $status=200): never {http_response_code($status);header('Content-Type: application/json');echo json_encode($data,JSON_THROW_ON_ERROR);exit;}
function makeReceipt(array $d,string $id,string $device): array {
    $l=$d['licenses'][$id]; $a=$l['devices'][$device];
    $claims=['productId'=>'zip','deviceId'=>$device,'licenseId'=>$id,'activationId'=>$a['id'],'email'=>$l['client'],'keySuffix'=>substr($l['key'],-4),'kind'=>'lifetime','devicesUsed'=>count($l['devices']),'deviceLimit'=>2,'validUntilUtc'=>gmdate('Y-m-d\TH:i:s\Z',time()+86400)];
    $payload=json_encode($claims,JSON_THROW_ON_ERROR);if(!openssl_sign($payload,$sig,$d['signer']['private'],OPENSSL_ALGO_SHA256))throw new RuntimeException('Signing failed');
    return ['payload'=>base64_encode($payload),'signature'=>base64_encode($sig)];
}
function decodeReceipt(array $d,mixed $receipt,string $device): array {
    if(!is_array($receipt)||!is_string($receipt['payload']??null)||!is_string($receipt['signature']??null)||!isset($d['signer']))throw new DomainException('Invalid receipt');
    $payload=base64_decode($receipt['payload'],true);$sig=base64_decode($receipt['signature'],true);
    if($payload===false||$sig===false||openssl_verify($payload,$sig,$d['signer']['public'],OPENSSL_ALGO_SHA256)!==1)throw new DomainException('Invalid receipt');
    $c=json_decode($payload,true); if(!is_array($c)||($c['productId']??'')!=='zip'||($c['deviceId']??'')!==$device||!is_string($c['licenseId']??null)||!is_string($c['activationId']??null))throw new DomainException('Invalid receipt');
    return $c;
}
function licenseApi(string $action): never {
    if($action==='public-key'){
        $pub=store(fn($d)=>$d['signer']['public']??null);
        if(!$pub)jsonOut(['error'=>'Signer not initialized by admin'],503);
        header('Content-Type: application/x-pem-file');header('Content-Disposition: attachment; filename="license-public.pem"');echo $pub;exit;
    }
    if(!in_array($action,['activate','refresh','deactivate'],true))jsonOut(['error'=>'Unknown endpoint'],404);
    if($_SERVER['REQUEST_METHOD']!=='POST')jsonOut(['error'=>'POST required'],405);
    if(!str_starts_with(strtolower($_SERVER['CONTENT_TYPE']??''),'application/json'))jsonOut(['error'=>'JSON required'],415);
    $raw=file_get_contents('php://input',false,null,0,16385);if($raw===false||strlen($raw)>16384)jsonOut(['error'=>'Invalid request'],400);
    $r=json_decode($raw,true);if(!is_array($r)||($r['productId']??'')!=='zip'||!is_string($r['deviceId']??null)||!preg_match('/^[a-f0-9]{32}$/D',$r['deviceId']))jsonOut(['error'=>'Invalid request'],400);
    $device=$r['deviceId'];
    try{$result=store(function(&$d)use($action,$r,$device){
        if($action==='activate'){
            $key=$r['licenseKey']??null;if(!is_string($key)||!preg_match('/^NOTO-TEST-ZIP-[A-F0-9]{40}$/D',$key))throw new DomainException('Invalid test license');
            $id=null;foreach($d['licenses'] as $i=>$l){if(hash_equals($l['key'],$key)){$id=$i;break;}}
            if($id===null||$d['licenses'][$id]['status']!=='active')throw new DomainException('License not active');
            if(!isset($d['signer']))throw new RuntimeException('Signer not initialized');
            $l=&$d['licenses'][$id];$l['devices']??=[];
            if(!isset($l['devices'][$device])){if(count($l['devices'])>=2)throw new DomainException('Device limit reached');$l['devices'][$device]=['id'=>token(16),'created'=>gmdate('c')];}
            $l['devices'][$device]['last']=gmdate('c');return makeReceipt($d,$id,$device);
        }
        $c=decodeReceipt($d,$r['receipt']??null,$device);$id=$c['licenseId'];
        if(!isset($d['licenses'][$id]))throw new DomainException('License not active');
        $l=&$d['licenses'][$id];$a=$l['devices'][$device]??null;
        if($action==='deactivate'){
            if($a&&hash_equals($a['id'],$c['activationId']))unset($l['devices'][$device]);
            elseif($a)throw new DomainException('Activation mismatch');
            return ['released'=>true];
        }
        if($l['status']!=='active'||!$a||!hash_equals($a['id'],$c['activationId']))throw new DomainException('Activation not active');
        $l['devices'][$device]['last']=gmdate('c');return makeReceipt($d,$id,$device);
    },true);jsonOut($result);}catch(DomainException $ex){jsonOut(['error'=>$ex->getMessage()],403);}
}

function updateUpload(string $name,int $limit): string {
    $f=$_FILES[$name]??null;
    if(!is_array($f)||($f['error']??null)!==UPLOAD_ERR_OK||!is_string($f['tmp_name']??null)||!is_uploaded_file($f['tmp_name']))throw new DomainException('Upload failed: '.$name.'. Check PHP upload limits.');
    $size=filesize($f['tmp_name']);if($size===false||$size<1||$size>$limit)throw new DomainException('Invalid upload size: '.$name);
    return $f['tmp_name'];
}
function releasePublish(array &$d): void {
    $manifestPath=updateUpload('manifest',32768);$packagePath=updateUpload('package',24*1024*1024);
    $pub=$d['update_public']??null;
    if(!$pub){$p=updateUpload('public_key',8192);$raw=file_get_contents($p);if(!is_string($raw)||!preg_match('/\A-----BEGIN PUBLIC KEY-----\s+[A-Za-z0-9+\/=\r\n]+-----END PUBLIC KEY-----\s*\z/D',$raw))throw new DomainException('Upload only the PUBLIC release key.');$k=openssl_pkey_get_public($raw);$details=$k?openssl_pkey_get_details($k):false;if(!$details||$details['type']!==OPENSSL_KEYTYPE_RSA||$details['bits']<3072)throw new DomainException('RSA 3072 or stronger public release key required.');$pub=$details['key'];}
    $envelope=json_decode((string)file_get_contents($manifestPath),true);if(!is_array($envelope)||!is_string($envelope['payload']??null)||!is_string($envelope['signature']??null))throw new DomainException('Invalid signed manifest.');
    $payload=base64_decode($envelope['payload'],true);$sig=base64_decode($envelope['signature'],true);
    if($payload===false||$sig===false||openssl_verify($payload,$sig,$pub,OPENSSL_ALGO_SHA256)!==1)throw new DomainException('Release signature is invalid.');
    $m=json_decode($payload,true);$v=$m['version']??null;$hash=$m['sha256']??null;$size=$m['size']??null;
    if(!is_array($m)||($m['schema']??null)!==2||($m['product']??null)!=='zip'||($m['platform']??null)!=='win-x64'||($m['channel']??null)!=='alpha'||!is_string($v)||!preg_match('/^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})-alpha$/D',$v)||($m['file']??null)!=='noto-zip-'.$v.'-win-x64.zip'||!is_int($size)||$size!==filesize($packagePath)||!is_string($hash)||!preg_match('/^[a-fA-F0-9]{64}$/D',$hash)||!hash_equals(strtolower($hash),hash_file('sha256',$packagePath)))throw new DomainException('Package does not match signed manifest.');
    if(isset($d['update_highest'])&&version_compare($v,$d['update_highest'],'<='))throw new DomainException('Release version must be newer than the highest published version.');
    $d['updates']??=[];if(count($d['updates'])>=20)throw new DomainException('Pilot release limit reached.');
    $id=strtolower($hash);$dest=__DIR__.'/.noto-pilot/update-'.$id.'.zip';
    if(!is_file($dest)&&!move_uploaded_file($packagePath,$dest))throw new RuntimeException('Package storage failed.');
    if(!is_file($dest)||!hash_equals($id,hash_file('sha256',$dest)))throw new RuntimeException('Package storage verification failed.');
    chmod($dest,0600);
    $d['update_public']=$pub;$d['update_highest']=$v;$d['update_active']=$v;
    $d['updates'][$v]=['manifest'=>['payload'=>$envelope['payload'],'signature'=>$envelope['signature']],'hash'=>$id,'size'=>$size,'file'=>$m['file'],'created'=>gmdate('c')];
}
function updateApi(string $action): never {
    if($_SERVER['REQUEST_METHOD']!=='GET')fail('GET required',405);
    $r=store(function($d){$v=$d['update_active']??null;return $v!==null?($d['updates'][$v]??null):null;});
    if(!$r)fail('No published update',404);
    if($action==='manifest')jsonOut($r['manifest']);
    if($action!=='package'||($_GET['file']??null)!==$r['file'])fail('Release not available',404);
    $path=__DIR__.'/.noto-pilot/update-'.$r['hash'].'.zip';
    if(!is_file($path)||filesize($path)!==$r['size']||!hash_equals($r['hash'],hash_file('sha256',$path)))fail('Package unavailable',503);
    header('Content-Type: application/zip');header('Content-Disposition: attachment; filename="'.$r['file'].'"');header('Content-Length: '.$r['size']);readfile($path);exit;
}

function csrf(): string {return '<input type="hidden" name="csrf" value="'.e($_SESSION['csrf']).'">';}
function form(string $a): string {return '<form method="post">'.csrf().'<input type="hidden" name="action" value="'.e($a).'">';}
function redirect(bool $admin=false): never {header('Location: portal.php'.($admin?'?admin=1':''),true,303);exit;}
$adminPage=isset($_GET['admin']);$role=$_SESSION['role']??'';$client=$_SESSION['client']??'';
try {
    if(isset($_GET['update'])){session_write_close();updateApi(is_string($_GET['update'])?$_GET['update']:'');}
    if(isset($_GET['license-api'])){session_write_close();licenseApi(is_string($_GET['license-api'])?$_GET['license-api']:'');}
    // Public catalog: only explicitly allowed fields, no client records.
    if(isset($_GET['catalog'])){header('Content-Type: application/json');echo json_encode(store(fn($d)=>$d['products']));exit;}
    // Application verification prototype: no account information, no payment or device activation.
    if(isset($_GET['verify'])){if($_SERVER['REQUEST_METHOD']!=='POST')fail('POST required',405);$key=field('key');$valid=false;if(preg_match('/^NOTO-TEST-ZIP-[A-F0-9]{40}$/D',$key))$valid=store(function($d)use($key){foreach($d['licenses'] as $l)if(hash_equals($l['key'],$key))return $l['status']==='active';return false;});header('Content-Type: application/json');echo json_encode(['valid'=>$valid,'environment'=>'test','product'=>'zip']);exit;}
    if($_SERVER['REQUEST_METHOD']==='POST'){
        if(!hash_equals($_SESSION['csrf'],field('csrf')))fail('Invalid form token',403);
        $a=field('action');
        if($a==='logout'){$_SESSION=[];session_regenerate_id(true);redirect($adminPage);}
        if($a==='login'){
            $code=field('code');if(strlen($code)>200)fail('Invalid access code',403);
            $digest=hash('sha256',$code);$who='';
            if(hash_equals(ADMIN_HASH,$digest))$who='admin';
            elseif(!$adminPage)$who=store(function($d)use($digest){foreach($d['clients'] as $id=>$v)if(hash_equals($v['hash'],$digest))return $id;return '';});
            if($who===''){usleep(300000);throw new DomainException('Invalid access code.');}
            session_regenerate_id(true);$_SESSION=['role'=>$who==='admin'?'admin':'client','client'=>$who,'csrf'=>bin2hex(random_bytes(32)),'last'=>time()];redirect($who==='admin');
        }
        if($role==='admin'){
            if($a==='publish-update'){store(function(&$d){releasePublish($d);},true);redirect(true);}
            if($a==='withdraw-update'){store(function(&$d){unset($d['update_active']);},true);redirect(true);}
            if($a==='signer'){store(function(&$d){initSigner($d);},true);redirect(true);}
            if($a==='release-device'){store(function(&$d){$id=field('id');$dev=field('device');if(isset($d['licenses'][$id]['devices'][$dev]))unset($d['licenses'][$id]['devices'][$dev]);},true);redirect(true);}
            if($a==='create'){ $name=field('alias');if(!preg_match('/^[A-Za-z0-9_-]{1,32}$/D',$name))throw new DomainException('Use a fictional alias (letters, digits, underscore or dash).');$code='TEST-'.token();store(function(&$d)use($name,$code){if(count($d['clients'])>=100)throw new DomainException('Pilot account limit reached.');if(isset($d['clients'][$name]))throw new DomainException('Alias already exists.');$d['clients'][$name]=['hash'=>hash('sha256',$code)];},true);$_SESSION['flash']='Client '.$name.' access code (shown once): '.$code;redirect(true);}
            if($a==='issue'){ $key=store(function(&$d){return issue($d,field('client'));},true);$_SESSION['flash']='Test license issued: '.$key;redirect(true);}
            if($a==='revoke'){store(function(&$d){$id=field('id');if(!isset($d['licenses'][$id]))throw new DomainException('Unknown license.');$d['licenses'][$id]['status']='revoked';},true);redirect(true);}
            if($a==='price'){store(function(&$d){$p=field('product');$v=field('price');if(!array_key_exists($p,$d['products'])||($v!==''&&!preg_match('/^[0-9]{1,5}$/D',$v)))throw new DomainException('Invalid example price.');$d['products'][$p]=$v===''?null:(int)$v;},true);redirect(true);}
        }
        if($role==='client'&&$a==='claim'){store(function(&$d)use($client){return issue($d,$client);},true);redirect();}
        fail('Not authorized',403);
    }
    $data=$role!==''?store(fn($d)=>$d):fresh();$error='';
} catch(DomainException $ex){$error=$ex->getMessage();$data=$role!==''?store(fn($d)=>$d):fresh();}catch(Throwable $ex){error_log('NOTO pilot storage error: '.$ex->getMessage());fail('Pilot storage unavailable. No data was intentionally published. Contact administrator.',503);}
$flash=$_SESSION['flash']??'';unset($_SESSION['flash']);
?>
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>noto.<?= $adminPage?'admin':'account' ?>. — private pilot</title><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Geist:wght@100..900&amp;display=swap" rel="stylesheet"><style>
:root{--ink:#191919;--muted:#666;--line:#e4e4e4;--orange:#ff7900}*{box-sizing:border-box}body{margin:0;background:#f6f6f5;color:var(--ink);font:15px/1.5 "Geist",Arial,sans-serif}a{color:inherit}header{background:#fff;border-bottom:1px solid var(--line);padding:24px max(5vw,20px);display:flex;justify-content:space-between;align-items:center;gap:15px;flex-wrap:wrap}main{max-width:1120px;margin:40px auto;padding:0 20px}.brand{font-size:30px;font-weight:900;letter-spacing:-.07em;text-decoration:none}.dot{display:inline-block;width:.165em;height:.165em;margin:0 .035em 0 .025em;vertical-align:baseline;background:var(--orange)}h1{font-size:clamp(38px,6vw,65px);letter-spacing:-.07em;line-height:1.05;margin:12px 0 24px}h2{font-size:25px;letter-spacing:-.04em;margin:0 0 15px}p{color:var(--muted)}.notice{border-left:3px solid var(--orange);padding:10px 16px;background:white;margin:20px 0}.card{background:white;border:1px solid var(--line);border-radius:16px;padding:24px;margin:18px 0;overflow-wrap:anywhere}.login{max-width:520px;margin:35px auto}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:16px}.grid .card{margin:0}.num{font-size:35px;font-weight:800}label{display:block;font-weight:650;margin-bottom:5px}input,select{width:100%;border:1px solid #ccc;border-radius:8px;padding:12px;font:inherit;margin-bottom:12px}button,.button{background:var(--ink);color:white;border:0;border-radius:99px;padding:11px 18px;font:650 13px "Geist",Arial,sans-serif;cursor:pointer;text-decoration:none;display:inline-block}button:focus-visible,input:focus-visible,a:focus-visible{outline:2px solid var(--orange);outline-offset:3px}form.inline{display:inline}header form{margin:0}table{border-collapse:collapse;width:100%;font-size:13px}td,th{border-bottom:1px solid var(--line);padding:12px 8px;text-align:left;vertical-align:top}.scroll{overflow-x:auto}code{font:13px "Geist",Arial,sans-serif;overflow-wrap:anywhere}.muted{color:var(--muted);font-size:13px}.err{color:#a12727}.ok{color:#19744a}.row{display:flex;gap:12px;align-items:center;flex-wrap:wrap}.row form{margin:0}.compact{max-width:340px}footer{padding:24px;color:var(--muted);text-align:center;font-size:12px}.nav{display:flex;gap:15px;align-items:center;flex-wrap:wrap}@media(max-width:600px){main{margin:22px auto}.card{padding:16px}header{padding:16px}.brand{font-size:26px}}

/* NOTO universal typography — Geist Sans */
:root{--font:"Geist",Arial,sans-serif}
html,body,body *,body *::before,body *::after,::placeholder,::file-selector-button{font-family:var(--font)!important}
button,input,select,textarea,option,optgroup,code,kbd,samp,pre{font-family:var(--font)!important}

/* 0.6.1 — consistent controls and release drop targets */
.dashboard-stats{margin-bottom:24px;gap:16px}
.dashboard-actions{margin-top:0;margin-bottom:24px;gap:16px}
button,.button{border-radius:10px;min-height:40px;padding:10px 18px;font-weight:650;line-height:1.35;transition:background .15s ease}
button:hover:not(:disabled),.button:hover{background:#393939}
button:disabled{opacity:.45;cursor:not-allowed}
.release-form{display:grid;grid-template-columns:minmax(0,1fr);gap:8px;margin:20px 0}
.release-form label{margin:0}
.release-form button{justify-self:start;margin-top:8px}
.drop-zone{position:relative;border:1.5px dashed #c9c9c9;border-radius:12px;background:#fafafa;margin-bottom:12px;min-height:90px;transition:border-color .15s,background .15s}
.drop-zone:hover,.drop-zone:focus-within,.drop-zone.is-dragging{border-color:var(--orange);background:#fff7ef}
.drop-zone.is-selected{border-style:solid;border-color:#a1c9b3;background:#f8fcf9}
.drop-zone.is-error{border-color:#a12727;background:#fff7f7}
.drop-zone input[type=file]{position:absolute;inset:0;width:100%;height:100%;opacity:0;cursor:pointer;margin:0;padding:0;z-index:1}
.drop-content{display:flex;align-items:center;gap:14px;padding:16px;min-height:90px;pointer-events:none}
.drop-type{display:grid;place-items:center;flex:none;width:46px;height:46px;border:1px solid var(--line);border-radius:10px;color:var(--ink);background:white;font-weight:800;font-size:12px;letter-spacing:-.02em}
.drop-details{flex:1;min-width:0;display:grid;gap:3px;overflow-wrap:anywhere}
.drop-details strong{font-size:14px;font-weight:650}.drop-details small{font-size:12px;color:var(--muted)}
.drop-zone .drop-state:empty{display:none}.drop-zone.is-selected .drop-state{color:#19744a}.drop-zone.is-error .drop-state{color:#a12727}
.choose-file{flex:none;padding:9px 13px;border:1px solid #ddd;border-radius:9px;background:white;font-size:13px;font-weight:650;white-space:nowrap}
@media(max-width:600px){.dashboard-stats,.dashboard-actions{margin-bottom:24px}.drop-content{flex-wrap:wrap;gap:10px;padding:12px}.choose-file{margin-left:auto}}
</style></head><body><header><a class="brand" href="index.html">noto<span class="dot"></span><?= $adminPage?'admin':'account' ?><span class="dot"></span></a><div class="nav"><a href="index.html">products.</a><?php if($role==='admin'): ?><a href="portal.php?admin=1">admin.</a><?php endif; ?><?php if($role!==''): ?><?= form('logout') ?><button>Sign out</button></form><?php endif; ?></div></header><main><div class="notice">Private test environment · no payment · fictional test accounts only · no email delivery</div>
<?php if($error): ?><p class="err" role="alert"><?=e($error)?></p><?php endif; ?><?php if($flash): ?><div class="card" role="status"><code><?=e($flash)?></code><p>Keep this code private. Do not upload it to GitHub.</p></div><?php endif; ?>
<?php if($role===''||($adminPage&&$role!=='admin')): ?><section class="card login"><h1><?= $adminPage?'admin':'account' ?><span class="dot"></span></h1><p>Enter your private pilot access code. Public registration is disabled.</p><?=form('login')?><label for="code">Access code</label><input id="code" name="code" type="password" required maxlength="200" autocomplete="current-password"><button>Sign in</button></form></section>
<?php elseif($role==='admin'): ?><h1>dashboard<span class="dot"></span></h1><section class="card"><h2>activation service<span class="dot"></span></h2><?php if(isset($data['signer'])): ?><p>RSA signing ready · 2 devices per test license · confirmations expire after 24 hours.</p><a class="button" href="portal.php?license-api=public-key">Download public key</a><?php else: ?><p>Initialize the server signing key once before building the Windows test app.</p><?=form('signer')?><button>Initialize activation service</button></form><?php endif; ?></section><div class="grid dashboard-stats"><div class="card">Test accounts<div class="num"><?=count($data['clients'])?></div></div><div class="card">Active licenses<div class="num"><?=count(array_filter($data['licenses'],fn($l)=>$l['status']==='active'))?></div></div><div class="card">Test orders<div class="num"><?=count($data['orders'])?></div></div></div><div class="grid dashboard-actions"><section class="card"><h2>customers<span class="dot"></span></h2><?=form('create')?><label>Fictional test alias</label><input name="alias" placeholder="tester01" required maxlength="32" pattern="[A-Za-z0-9_-]+"><button>Create test account</button></form></section><section class="card"><h2>issue license<span class="dot"></span></h2><p>noto.zip. · test only · no charge</p><?=form('issue')?><label>Test account</label><select name="client" required><?php foreach($data['clients'] as $id=>$c): ?><option><?=e($id)?></option><?php endforeach; ?></select><button <?=empty($data['clients'])?'disabled':''?>>Issue test license</button></form></section></div><section class="card"><h2>updates<span class="dot"></span></h2><p>Signed alpha releases · noto.zip. · Windows x64 only. Upload the files prepared by the local release builder. Never upload the private signing key.</p><p>Active release: <b><?=e($data['update_active']??'None')?></b> · PHP upload limit: <?=e(ini_get('upload_max_filesize'))?> · POST limit: <?=e(ini_get('post_max_size'))?></p><form class="release-form" method="post" enctype="multipart/form-data"><?=csrf()?><input type="hidden" name="action" value="publish-update"><?php if(!isset($data['update_public'])): ?><label for="release-public_key">Public release key (first time only)</label><div class="drop-zone" data-ext=".pem"><input id="release-public_key" type="file" name="public_key" accept=".pem" required aria-describedby="hint-public_key state-public_key"><div class="drop-content"><span class="drop-type" aria-hidden="true">PEM</span><div class="drop-details"><strong class="drop-name">Drop .pem file here</strong><small id="hint-public_key">Public key only · never a private signing key</small><small class="drop-state" id="state-public_key" aria-live="polite"></small></div><span class="choose-file" aria-hidden="true">Choose file</span></div></div><?php else: ?><p class="ok">Release verification key pinned.</p><?php endif; ?><label for="release-manifest">Signed release manifest (.json)</label><div class="drop-zone" data-ext=".json"><input id="release-manifest" type="file" name="manifest" accept=".json" required aria-describedby="hint-manifest state-manifest"><div class="drop-content"><span class="drop-type" aria-hidden="true">JSON</span><div class="drop-details"><strong class="drop-name">Drop .json file here</strong><small id="hint-manifest">Signed version information</small><small class="drop-state" id="state-manifest" aria-live="polite"></small></div><span class="choose-file" aria-hidden="true">Choose file</span></div></div><label for="release-package">Compiled release package (.zip)</label><div class="drop-zone" data-ext=".zip"><input id="release-package" type="file" name="package" accept=".zip" required aria-describedby="hint-package state-package"><div class="drop-content"><span class="drop-type" aria-hidden="true">ZIP</span><div class="drop-details"><strong class="drop-name">Drop .zip file here</strong><small id="hint-package">Compiled Windows release</small><small class="drop-state" id="state-package" aria-live="polite"></small></div><span class="choose-file" aria-hidden="true">Choose file</span></div></div><button>Publish verified update</button></form><?php if(isset($data['update_active'])): ?><?=form('withdraw-update')?><button>Withdraw active update</button></form><?php endif; ?><div class="scroll"><table><tr><th>Version</th><th>Published</th><th>Status</th></tr><?php foreach(array_reverse($data['updates']??[],true) as $v=>$r): ?><tr><td><?=e($v)?></td><td><?=e($r['created'])?></td><td><?=($data['update_active']??null)===$v?'Active':'Inactive'?></td></tr><?php endforeach; ?></table></div><p class="muted">The existing static GitHub update feed is not changed. New pilot builds use this panel.</p></section><section class="card"><h2>products<span class="dot"></span></h2><p>Example catalog prices in PLN. Changes are published to the public catalog; no checkout takes money.</p><div class="scroll"><table><tr><th>Product</th><th>Example price</th><th>License pilot</th></tr><?php foreach($data['products'] as $id=>$price): ?><tr><td>noto.<?=e($id)?>.</td><td><?=form('price')?><input type="hidden" name="product" value="<?=e($id)?>"><div class="row"><input style="width:110px;margin:0" name="price" value="<?=e($price??'')?>" placeholder="TBA" pattern="[0-9]{0,5}"><button>Save</button></div></form></td><td><?=$id==='zip'?'Enabled':'Not yet'?></td></tr><?php endforeach; ?></table></div></section><section class="card"><h2>licenses<span class="dot"></span></h2><div class="scroll"><table><tr><th>Account</th><th>License</th><th>Status</th><th>Devices</th><th>Action</th></tr><?php foreach($data['licenses'] as $id=>$l): ?><tr><td><?=e($l['client'])?></td><td><code><?=e($l['key'])?></code><div class="muted"><?=e($l['created'])?></div></td><td><?=e($l['status'])?></td><td><?=count($l['devices']??[])?> / 2<?php foreach($l['devices']??[] as $dev=>$activation): ?><div class="muted"><?=e(substr($dev,-8))?> · <?=e($activation['last']??'')?></div><?=form('release-device')?><input type="hidden" name="id" value="<?=e($id)?>"><input type="hidden" name="device" value="<?=e($dev)?>"><button>Release device</button></form><?php endforeach; ?></td><td><?php if($l['status']==='active'): ?><?=form('revoke')?><input type="hidden" name="id" value="<?=e($id)?>"><button>Revoke</button></form><?php endif; ?></td></tr><?php endforeach; ?></table></div></section><section class="card"><h2>orders<span class="dot"></span></h2><div class="scroll"><table><tr><th>Reference</th><th>Account</th><th>Product</th><th>Amount</th><th>Created</th></tr><?php foreach($data['orders'] as $id=>$o): ?><tr><td><?=e($id)?></td><td><?=e($o['client'])?></td><td>noto.zip.</td><td>0 PLN · test</td><td><?=e($o['created'])?></td></tr><?php endforeach; ?></table></div></section>
<?php elseif($role==='client'): ?><h1>account<span class="dot"></span></h1><p>Test account: <?=e($client)?></p><section class="card"><h2>noto.zip<span class="dot"></span></h2><p>Request a server-issued test license. No payment. Use this key in the Windows pilot build; installer not published.</p><?=form('claim')?><button>Get test license — free</button></form></section><section class="card"><h2>licenses<span class="dot"></span></h2><?php foreach($data['licenses'] as $l): if($l['client']!==$client)continue; ?><div class="notice"><b>noto.zip. · <?=e($l['status'])?></b><p><code><?=e($l['key'])?></code></p><small><?=e($l['created'])?> · <?=count($l['devices']??[])?> / 2 devices · pilot</small></div><?php endforeach; ?></section><section class="card"><h2>orders<span class="dot"></span></h2><?php foreach($data['orders'] as $id=>$o): if($o['client']!==$client)continue; ?><p><?=e($id)?> · noto.zip. · 0 PLN · test · <?=e($o['created'])?></p><?php endforeach; ?></section><?php endif; ?></main><footer>NOTO.STUDIO · private pilot 0.6.1</footer>
<script nonce="<?=e($uiNonce)?>">
'use strict';
for(const zone of document.querySelectorAll('.drop-zone')){
 const input=zone.querySelector('input[type=file]'),name=zone.querySelector('.drop-name'),state=zone.querySelector('.drop-state'),ext=zone.dataset.ext;
 function showError(msg){zone.classList.remove('is-selected');zone.classList.add('is-error');name.textContent='Drop '+ext+' file here';state.textContent=msg;}
 function validate(file){return file && file.name.toLowerCase().endsWith(ext) && !(ext==='.pem' && /private/i.test(file.name));}
 function update(){zone.classList.remove('is-selected','is-error');state.textContent='';name.textContent='Drop '+ext+' file here';const f=input.files[0];if(!f)return;if(!validate(f)){input.value='';showError('Choose a '+ext+' file'+(ext==='.pem'?' containing only the public key.':'.'));return;}name.textContent=f.name;state.textContent='Selected · '+(f.size/1024).toFixed(1)+' KB';zone.classList.add('is-selected');}
 input.addEventListener('change',update);
 zone.addEventListener('dragover',event=>{event.preventDefault();event.dataTransfer.dropEffect='copy';zone.classList.add('is-dragging');});
 zone.addEventListener('dragleave',event=>{if(!zone.contains(event.relatedTarget))zone.classList.remove('is-dragging');});
 zone.addEventListener('drop',event=>{event.preventDefault();zone.classList.remove('is-dragging');const files=event.dataTransfer.files;if(files.length!==1||!validate(files[0])){input.value='';showError('Drop exactly one '+ext+' file'+(ext==='.pem'?' containing only the public key.':'.'));return;}try{const transfer=new DataTransfer();transfer.items.add(files[0]);input.files=transfer.files;update();}catch{input.value='';showError('Drag and drop is unavailable. Use Choose file.');}});
}
</script></body></html>
