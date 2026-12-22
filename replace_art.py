"""Version-checked, reversible Stella Sora local artwork replacement."""
from __future__ import annotations

import argparse
import base64
import collections
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
import copy
import ctypes
import datetime
import gc
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading
import time
import traceback
import uuid

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / '.runtime'))
STATE = ROOT / 'backups/active.json'
ART = re.compile(r'^(?:char_(?:2d_|avg_2d_|l2d_|2dsp_)|npc_(?:2d_|l2d_)|disc_|cg_|icon-|image(?:avg)?-)')
COVER = re.compile(r'^ui_gachacover_cover_\d+\.unity3d$')
ICON = re.compile(r'^icon-[0-9a-f]+\.unity3d$')
ICON_PORTRAIT = re.compile(r'^assets/assetbundles/icon/(?:head/head_\d+_[a-z0-9_]+|avghead/avg\d+_\d+/avg\d+_\d+_\d+)\.png$')
COVER_TEXTURE = re.compile(r'^assets/assetbundles/ui_gachacover/cover_\d+/(?:sprite|textures?)/(?:(?:bg|zs|fx)_gacha_)[a-z0-9_]+\.png$')
UI_ART = {'ui_big_sprites.unity3d': re.compile(r'^assets/assetbundles/ui/big_sprites/zs_startowerhandbook_entrance\d+\.png$')}
HASH_CACHE = {}
PERSISTENT_HASHES = None
RECOVERY_HASHES = {}
FORCE_FULL_HASHES = False
HASH_STATS = collections.Counter()
WINDOWS_API = None
VOLUME_CACHE = {}
HASH_LOCKS = [threading.RLock() for _ in range(64)]
HASH_STATS_LOCK = threading.Lock()


def io_map(function, items):
    items = list(items)
    if len(items) < 16:
        return list(map(function, items))
    with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 1)) as pool:
        return list(pool.map(function, items))


def windows_api():
    """Use native metadata/process APIs without starting PowerShell or WMI."""
    global WINDOWS_API
    if WINDOWS_API is None:
        from ctypes import wintypes as w

        class BasicInfo(ctypes.Structure):
            _fields_ = [(name, ctypes.c_longlong) for name in
                        ('creation', 'access', 'write', 'change')] + [('attributes', w.DWORD)]

        class FileInfo(ctypes.Structure):
            _fields_ = [('attributes', w.DWORD), ('creation', w.FILETIME),
                        ('access', w.FILETIME), ('write', w.FILETIME), ('volume', w.DWORD),
                        ('size_hi', w.DWORD), ('size_lo', w.DWORD), ('links', w.DWORD),
                        ('id_hi', w.DWORD), ('id_lo', w.DWORD)]

        class ProcessEntry(ctypes.Structure):
            _fields_ = [('size', w.DWORD), ('usage', w.DWORD), ('pid', w.DWORD),
                        ('heap', ctypes.c_size_t), ('module', w.DWORD), ('threads', w.DWORD),
                        ('parent', w.DWORD), ('priority', w.LONG), ('flags', w.DWORD),
                        ('name', w.WCHAR * 260)]

        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        signatures = {
            'CreateFileW': ([w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE], w.HANDLE),
            'GetFileInformationByHandleEx': ([w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD], w.BOOL),
            'GetFileInformationByHandle': ([w.HANDLE, ctypes.POINTER(FileInfo)], w.BOOL),
            'GetVolumeInformationByHandleW': ([w.HANDLE, w.LPWSTR, w.DWORD, w.LPDWORD,
                                              w.LPDWORD, w.LPDWORD, w.LPWSTR, w.DWORD], w.BOOL),
            'CloseHandle': ([w.HANDLE], w.BOOL),
            'CreateToolhelp32Snapshot': ([w.DWORD, w.DWORD], w.HANDLE),
            'Process32FirstW': ([w.HANDLE, ctypes.POINTER(ProcessEntry)], w.BOOL),
            'Process32NextW': ([w.HANDLE, ctypes.POINTER(ProcessEntry)], w.BOOL),
            'OpenProcess': ([w.DWORD, w.BOOL, w.DWORD], w.HANDLE),
            'QueryFullProcessImageNameW': ([w.HANDLE, w.DWORD, w.LPWSTR, w.LPDWORD], w.BOOL),
        }
        for name, (args, result) in signatures.items():
            fn = getattr(kernel, name)
            fn.argtypes, fn.restype = args, result
        WINDOWS_API = kernel, BasicInfo, ProcessEntry, FileInfo
    return WINDOWS_API


def windows_file_signature(path):
    # Read identity, size and timestamps from one handle. A separate stat call
    # would open the same file again and could observe another file after rename.
    if os.name != 'nt' or str(path).startswith('\\\\'):
        return None
    kernel, BasicInfo, _, FileInfo = windows_api()
    # Do not reuse metadata while another handle has write access: NTFS can
    # defer timestamp updates until that writer closes its handle.
    handle = kernel.CreateFileW(str(path), 0x80000000, 5, None, 3, 0x02000000, None)
    if handle == ctypes.c_void_p(-1).value:
        return None
    try:
        identity = FileInfo()
        if not kernel.GetFileInformationByHandle(handle, ctypes.byref(identity)):
            return None
        device = identity.volume
        if device not in VOLUME_CACHE:
            filesystem = ctypes.create_unicode_buffer(32)
            ok = kernel.GetVolumeInformationByHandleW(handle, None, 0, None, None, None,
                                                      filesystem, len(filesystem))
            VOLUME_CACHE[device] = bool(ok and filesystem.value == 'NTFS')
        if not VOLUME_CACHE[device]:
            return None
        info = BasicInfo()
        if not kernel.GetFileInformationByHandleEx(handle, 0, ctypes.byref(info), ctypes.sizeof(info)):
            return None
        if info.change <= 0:
            return None
        def unix_ns(stamp):
            return ((stamp.dwHighDateTime << 32 | stamp.dwLowDateTime) - 116444736000000000) * 100
        return (identity.size_hi << 32 | identity.size_lo, unix_ns(identity.write),
                unix_ns(identity.creation), identity.id_hi << 32 | identity.id_lo,
                device, info.change)
    finally:
        kernel.CloseHandle(handle)


def recovery_checksum(records):
    payload = json.dumps(records, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(payload).hexdigest()


def read_hash_cache(file, *, recovery=False):
    try:
        data = json.loads(file.read_bytes())
        if data['version'] != 1 or not isinstance(data['files'], dict):
            return {}
        if recovery and data.get('checksum') != recovery_checksum(data['files']):
            return {}
        records = {}
        for path, entry in data['files'].items():
            if not isinstance(entry, list) or len(entry) != 2:
                continue
            signature, hashes = entry
            if (not isinstance(signature, list) or len(signature) != 6
                    or not all(isinstance(n, int) for n in signature)
                    or not isinstance(hashes, dict) or not hashes
                    or any(name not in ('sha256', 'md5') or not isinstance(value, str)
                           or not re.fullmatch('[0-9a-f]{' + str(64 if name == 'sha256' else 32) + '}', value)
                           for name, value in hashes.items())):
                continue
            records[path] = entry
        return records
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def load_hash_cache(full=False, for_restore=False):
    global PERSISTENT_HASHES, RECOVERY_HASHES, FORCE_FULL_HASHES
    HASH_CACHE.clear()
    HASH_STATS.clear()
    FORCE_FULL_HASHES = full
    PERSISTENT_HASHES = read_hash_cache(ROOT / '.work/file-hashes.json')
    RECOVERY_HASHES = (read_hash_cache(ROOT / 'backups/restore-hashes.json', recovery=True)
                       if for_restore and not full else {})


def remember_hashes(key, hashes):
    # Workers return SHA-256 for direct JP sources. Keep the MD5 already read
    # by the parent, otherwise the next update would reread those same files.
    known = HASH_CACHE.get(key) if os.name != 'nt' or key[-1] is not None else None
    if known is not None and known is not hashes:
        known.update(hashes)
        hashes = known
    HASH_CACHE[key] = hashes
    if PERSISTENT_HASHES is not None and key[-1] is not None:
        PERSISTENT_HASHES[key[0]] = [list(key[1:]), hashes]


def save_hash_cache(recovery_root=None):
    if PERSISTENT_HASHES is None:
        return
    try:
        file = ROOT / '.work/file-hashes.json'
        data = {'version': 1, 'files': PERSISTENT_HASHES}
        if recovery_root is not None:
            # Keep the evidence needed for undo alongside its backups. A reset
            # of the disposable planning cache must not force a full game read.
            file = ROOT / 'backups/restore-hashes.json'
            prefixes = tuple(os.path.join(os.path.normcase(os.path.abspath(p)), '')
                             for p in (recovery_root, ROOT / 'backups/objects'))
            records = {p: entry for p, entry in PERSISTENT_HASHES.items() if p.startswith(prefixes)}
            data.update(files=records, checksum=recovery_checksum(records))
        save_json(file, data, compact=True)
    except (OSError, ValueError) as exc:
        # Cache failure must never turn a successful switch into rollback.
        print('校验缓存未能保存，下次将重新读取文件：' + str(exc), flush=True)


def hash_key(path):
    signature = windows_file_signature(path)
    if signature is None:
        st = path.stat()
        signature = st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino, st.st_dev, None
    return (os.path.normcase(os.path.abspath(path)), *signature)


def digest(path, algorithm='sha256'):
    path = Path(path)
    # A backup can be requested by several layers. Serialize only the same
    # file (or lock stripe), not independent disk reads.
    with HASH_LOCKS[hash(os.path.normcase(os.path.abspath(path))) % len(HASH_LOCKS)]:
        return file_digest(path, algorithm)


def file_digest(path, algorithm):
    key = hash_key(path)
    # A live writer may defer Windows timestamp updates until close. Without
    # ChangeTime, don't even reuse an earlier in-process content check.
    hashes = HASH_CACHE.get(key, {}) if os.name != 'nt' or key[-1] is not None else {}
    if algorithm not in hashes and not FORCE_FULL_HASHES and PERSISTENT_HASHES is not None and key[-1] is not None:
        signature = list(key[1:])
        for records in (PERSISTENT_HASHES, RECOVERY_HASHES):
            saved = records.get(key[0])
            if saved and saved[0] == signature:
                hashes.update(saved[1])
                if algorithm in hashes:
                    with HASH_STATS_LOCK:
                        HASH_STATS['reused'] += 1
                    break
    if algorithm not in hashes:
        with path.open('rb') as f:
            h = hashlib.file_digest(f, algorithm)
        if hash_key(path) != key:
            raise RuntimeError('校验期间文件发生变化：' + str(path))
        hashes[algorithm] = h.hexdigest()
        with HASH_STATS_LOCK:
            HASH_STATS['read'] += 1
            HASH_STATS['bytes'] += key[1]
    remember_hashes(key, hashes)
    return hashes[algorithm]


def verified_move(src, dst, expected):
    # Rename preserves the verified file identity; record its new ChangeTime.
    if digest(src) != expected:
        raise RuntimeError('切换文件校验失败：' + str(src))
    hashes = HASH_CACHE[hash_key(src)]
    dst.parent.mkdir(parents=True, exist_ok=True)
    os.replace(src, dst)
    remember_hashes(hash_key(dst), hashes)
    if PERSISTENT_HASHES is not None:
        PERSISTENT_HASHES.pop(os.path.normcase(os.path.abspath(src)), None)


def slot_prefix(rel):
    return '.art-switch/' + hashlib.sha256(rel.replace('\\', '/').encode('utf-8')).hexdigest() + '.'


def switch_slot(cn, rel, kind):
    safe(cn, rel)
    return safe(cn, slot_prefix(rel) + kind)


def restore_entry(cn, entry):
    # Resolve the live path again at the point of mutation, and each slot
    # independently, including when recovering an interrupted switch.
    target = safe(cn, entry['path'])
    prefix = slot_prefix(entry['path'])
    original_sha = entry['original']
    if original_sha:
        # Validate the return source before taking the live file away.
        parked = safe(cn, prefix + 'original') if entry.get('switch') else None
        use_parked = parked is not None and parked.is_file() and digest(parked) == original_sha
        if not use_parked:
            backup = safe(ROOT / 'backups/objects', original_sha)
            if not backup.is_file() or digest(backup) != original_sha:
                raise RuntimeError('原件校验失败：' + entry['path'])
    if target.is_file():
        verified_move(target, safe(cn, prefix + 'patched'), entry['patched'])
    if original_sha:
        if use_parked:
            verified_move(parked, target, original_sha)
        else:
            atomic_copy(backup, target)


def safe(root, rel):
    base = root.resolve()
    p = (root / rel).resolve()
    def comparable(path):
        value = str(path)
        # Windows realpath can retain the long-path prefix when a missing
        # parent is created concurrently (ERROR_PATH_NOT_FOUND becomes
        # ERROR_FILE_NOT_FOUND). Compare namespaces equally; return the actual
        # resolved path unchanged so long paths keep their access semantics.
        if os.name == 'nt':
            if value[:8].lower() == '\\\\?\\unc\\':
                value = '\\\\' + value[8:]
            elif value.startswith('\\\\?\\') and len(value) > 6 and value[5:7] == ':\\':
                value = value[4:]
        return Path(value)
    base_key, path_key = comparable(base), comparable(p)
    if not path_key.is_relative_to(base_key) or path_key == base_key:
        raise RuntimeError(f'路径越界：{rel}')
    return p


def save_json(path, value, compact=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix('.tmp')
    with tmp.open('w', encoding='utf-8', newline='\n') as f:
        if compact:
            f.write(json.dumps(value, ensure_ascii=False, separators=(',', ':')))
        else:
            json.dump(value, f, ensure_ascii=False, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def atomic_copy(src, dst):
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(dst.name + '.art-' + uuid.uuid4().hex + '.tmp')
    try:
        shutil.copyfile(src, tmp)
        with tmp.open('r+b') as f:
            os.fsync(f.fileno())
        if digest(src) != digest(tmp):
            raise RuntimeError(f'复制校验失败：{dst.name}')
        verified_move(tmp, dst, digest(src))
    finally:
        if tmp.exists():
            tmp.unlink()


def validate_roots(cn, jp):
    if cn == jp or not (cn / 'xtlr.exe').is_file() or not (jp / 'StellaSora.exe').is_file():
        raise ValueError('请选择国服 xtlr.exe 所在文件夹，以及日服 StellaSora.exe 所在文件夹（不是启动器目录）。')


def choose_folder(label, exe):
    print(f'请选择{label}目录（包含 {exe} 的文件夹）。', flush=True)
    # Embedded Python has no Tk; use the Windows folder picker without extra dependencies.
    script = """
Add-Type -AssemblyName System.Windows.Forms
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$dialog = New-Object System.Windows.Forms.FolderBrowserDialog
$dialog.Description = '__TITLE__'
$dialog.ShowNewFolderButton = $false
try {
    if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        [Console]::Write($dialog.SelectedPath)
    } else { exit 2 }
} finally { $dialog.Dispose() }
""".replace('__TITLE__', f'选择{label}目录（包含 {exe} 的文件夹）')
    encoded = base64.b64encode(script.encode('utf-16-le')).decode('ascii')
    result = subprocess.run(['powershell.exe', '-NoProfile', '-STA', '-EncodedCommand', encoded],
                            capture_output=True, encoding='utf-8', errors='replace', creationflags=0x08000000)
    if result.returncode == 2:
        raise RuntimeError('已取消选择，原配置和游戏文件未修改。')
    if result.returncode or not result.stdout.strip():
        print('无法打开目录窗口，请粘贴文件夹路径；直接回车取消。')
        selected = input(f'{label}目录：').strip().strip('"')
        if not selected:
            raise RuntimeError('已取消选择，原配置和游戏文件未修改。')
    else:
        selected = result.stdout.strip()
    return Path(selected).resolve()


def configure_roots():
    cn = choose_folder('国服', 'xtlr.exe')
    if not (cn / 'xtlr.exe').is_file():
        raise RuntimeError('所选国服目录没有 xtlr.exe，未保存配置。')
    jp = choose_folder('日服', 'StellaSora.exe')
    validate_roots(cn, jp)
    state = read_state()
    if state and Path(state['cn']).resolve() != cn:
        raise RuntimeError('旧国服目录仍有未恢复的替换，请先一键恢复，再切换国服目录。未保存配置。')
    cfg = {}
    for key, path in (('cn', cn), ('jp', jp)):
        try:
            cfg[key] = Path(os.path.relpath(path, ROOT)).as_posix()
        except ValueError:  # Different Windows drives cannot use relative paths.
            cfg[key] = path.as_posix()
    save_json(ROOT / 'settings.json', cfg)
    print(f'目录已保存。\n国服：{cn}\n日服：{jp}', flush=True)
    return cn, jp


def roots():
    try:
        cfg = json.loads((ROOT / 'settings.json').read_text(encoding='utf-8-sig'))
        if not all(isinstance(cfg[k], str) and cfg[k].strip() for k in ('cn', 'jp')):
            raise ValueError('目录配置为空。')
        cn, jp = [(ROOT / cfg[k]).resolve() for k in ('cn', 'jp')]
        validate_roots(cn, jp)
    except (OSError, ValueError, KeyError, TypeError):
        print('尚未设置游戏目录，或原路径已失效，需要选择两服目录。', flush=True)
        return configure_roots()
    return cn, jp


def ensure_closed():
    kernel, _, ProcessEntry, _ = windows_api()
    snapshot = kernel.CreateToolhelp32Snapshot(2, 0)
    if snapshot == ctypes.c_void_p(-1).value:
        raise RuntimeError('无法检查游戏进程，未修改资源。')
    try:
        entry = ProcessEntry()
        entry.size = ctypes.sizeof(entry)
        ok = kernel.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            name = entry.name.lower()
            blocked = name in ('xtlr.exe', 'stellasora.exe') or bool(
                re.search(r'stellasora_(cn|jp)_gamelauncher', name))
            if not blocked:
                process = kernel.OpenProcess(0x1000, False, entry.pid)
                if process:
                    try:
                        path = ctypes.create_unicode_buffer(32768)
                        size = ctypes.c_ulong(len(path))
                        if kernel.QueryFullProcessImageNameW(process, 0, path, ctypes.byref(size)):
                            blocked = bool(re.search(r'StellaSora_(CN|JP)_Gamelauncher', path.value, re.I))
                    finally:
                        kernel.CloseHandle(process)
            if blocked:
                raise RuntimeError('请退出国服、日服游戏及启动器后再运行。')
            ok = kernel.Process32NextW(snapshot, ctypes.byref(entry))
        if ctypes.get_last_error() != 18:  # ERROR_NO_MORE_FILES
            raise RuntimeError('无法完整检查游戏进程，未修改资源。')
    finally:
        kernel.CloseHandle(snapshot)


def manifest(root):
    p = root / 'Persistent_Store/ss_win.mani'
    payload = p.read_bytes()
    meta, rows = {}, {}
    for line in payload.decode('utf-8-sig').splitlines():
        if line.startswith('$'):
            k, _, v = line.partition(':')
            if k in ('$CLIENT_VER', '$GAME_VER', '$RES_VER'):
                meta[k[1:]] = v
        else:
            bits = line.split('|')
            if len(bits) >= 4 and bits[0].endswith('.unity3d'):
                if Path(bits[0]).name != bits[0]:
                    raise RuntimeError('资源文件名格式发生变化，停止。')
                rows[bits[0]] = {'md5': bits[1].zfill(32).lower(), 'size': int(bits[2])}
    if not rows or len(meta) != 3:
        raise RuntimeError('资源清单格式变化或不完整。')
    return meta, rows, hashlib.sha256(payload).hexdigest()


def layers(root, name):
    data = 'xtlr_Data' if (root / 'xtlr.exe').exists() else 'StellaSora_Data'
    return [root / 'Patch_Store/AssetBundles' / name,
            root / 'Persistent_Store/AssetBundles' / name,
            root / data / 'StreamingAssets/InstallResource' / name]


def original(root, name, row):
    for p in layers(root, name):
        if p.is_file() and p.stat().st_size == row['size'] and digest(p, 'md5') == row['md5']:
            return p
    raise RuntimeError(f'{root.name} 缺少与当前清单匹配的 {name}；请先完成更新或资源修复。')


def read_state():
    return json.loads(STATE.read_text(encoding='utf-8')) if STATE.exists() else None


def client_values(path):
    if not path.is_file():
        return {}
    return dict(line.split(':', 1) for line in path.read_text(encoding='utf-8-sig').splitlines() if ':' in line)


def snapshot_client_state(cn):
    entries = []
    for name in ('file_versions.dat', 'prefs.dat'):
        path = cn / name
        if path.is_file():
            sha = digest(path)
            backup = ROOT / 'backups/objects' / sha
            if not backup.exists():
                atomic_copy(path, backup)
            if digest(backup) != sha:
                raise RuntimeError('客户端状态备份校验失败：' + name)
            entries.append({'path': name, 'original': sha})
    return entries


def recover_update_bases(cn, state):
    """Recover missing originals only when the current official manifest agrees."""
    _, rows, _ = manifest(cn)
    recovered = 0
    for e in state['entries']:
        p = safe(cn, e['path'])
        row = rows.get(p.name)
        if p.exists() or not e['original'] or not row:
            continue
        b = safe(ROOT / 'backups/objects', e['original'])
        if not b.is_file() or digest(b) != e['original']:
            raise RuntimeError('备份损坏，停止补回：' + e['path'])
        if b.stat().st_size == row['size'] and digest(b, 'md5') == row['md5']:
            atomic_copy(b, p)
            recovered += 1
    return recovered


def restore_file_index_entries(cn, state):
    """Restore exact snapshot lines for verified originals, retaining other updates."""
    entry = next((e for e in state.get('client_state', []) if e['path'] == 'file_versions.dat'), None)
    path = cn / 'file_versions.dat'
    if not entry or not path.is_file():
        return 0
    backup = safe(ROOT / 'backups/objects', entry['original'])
    if not backup.is_file() or digest(backup) != entry['original']:
        raise RuntimeError('客户端索引备份损坏，停止恢复。')
    originals = {}
    for e in state['entries']:
        p = safe(cn, e['path'])
        if e['original'] and p.is_file() and digest(p) == e['original']:
            key = ('\\' + str(p.relative_to(cn)).replace('/', '\\')).encode('utf-8')
            originals[key] = p
    replacements = {}
    for line in backup.read_bytes().splitlines(keepends=True):
        key, sep, value = line.rstrip(b'\r\n').partition(b'|')
        if key in originals and sep and value.decode('ascii').lower().zfill(32) == digest(originals[key], 'md5'):
            replacements[key] = line
    current = path.read_bytes()
    output, seen, changed = [], set(), 0
    for line in current.splitlines(keepends=True):
        key = line.rstrip(b'\r\n').partition(b'|')[0]
        replacement = replacements.get(key, line)
        if key in replacements:
            if key in seen:
                changed += 1
                continue
            seen.add(key)
        changed += int(replacement != line)
        output.append(replacement)
    result = b''.join(output)
    for key, line in replacements.items():
        if key not in seen:
            if result and not result.endswith(b'\n'):
                result += b'\n'
            result += line
            changed += 1
    if changed:
        # Keep a recoverable copy and use binary I/O: CRLF regeneration breaks the client.
        saved = ROOT / 'backups/objects' / digest(path)
        if not saved.exists():
            atomic_copy(path, saved)
        tmp = ROOT / '.work' / ('index-' + uuid.uuid4().hex)
        tmp.parent.mkdir(parents=True, exist_ok=True)
        try:
            tmp.write_bytes(result)
            atomic_copy(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
        print(f'已恢复 {changed} 条原文件索引，保留其他客户端记录。', flush=True)
    return changed


def check_restored_bases(cn, state):
    _, rows, _ = manifest(cn)
    missing = []
    for name in sorted({Path(e['path']).name for e in state['entries']}):
        if name in rows:
            try:
                original(cn, name, rows[name])
            except RuntimeError:
                missing.append(name)
    if missing:
        raise RuntimeError('恢复后仍缺少官方更新所需原件，请先修复游戏资源：' + '、'.join(missing[:12]))


def write_client_bytes(path, payload):
    """Back up client records and replace bytes without newline conversion."""
    if path.is_file():
        if path.read_bytes() == payload:
            return
        backup = ROOT / 'backups/objects' / digest(path)
        if not backup.exists():
            atomic_copy(path, backup)
        if digest(backup) != digest(path):
            raise RuntimeError('客户端记录备份校验失败：' + path.name)
    tmp = ROOT / '.work' / ('client-' + uuid.uuid4().hex)
    tmp.parent.mkdir(parents=True, exist_ok=True)
    try:
        tmp.write_bytes(payload)
        atomic_copy(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def audit_official_bundles(cn, progress=False):
    """Include bundles never modified by the artwork switch."""
    _, rows, fingerprint = manifest(cn)
    missing, verified = [], {}
    candidates = collections.defaultdict(list)
    canonical_names = {os.path.normcase(name): name for name in rows}
    # Directory enumeration supplies sizes without tens of thousands of
    # separate existence/stat calls. digest still checks live identity/content.
    for folder in layers(cn, ''):
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    name = canonical_names.get(os.path.normcase(entry.name))
                    row = rows.get(name)
                    if row is None or not entry.is_file():
                        continue
                    if entry.stat().st_size == row['size']:
                        candidates[name].append(folder / name)
        except FileNotFoundError:
            continue
    # Even files with unchanged sizes/mtimes may need a content read. Batch
    # the work to overlap those reads without a separate future per file.
    def check_batch(names):
        checked = []
        for name in names:
            md5 = rows[name]['md5']
            for path in candidates.get(name, ()):
                if digest(path, 'md5') == md5:
                    key = ('\\' + str(path.relative_to(cn)).replace('/', '\\')).encode('utf-8')
                    checked.append((name, key, md5.encode('ascii')))
                    break
            else:
                checked.append((name, None, None))
        return checked

    names = list(rows)
    batches = (names[i:i + 32] for i in range(0, len(names), 32))
    for checked in io_map(check_batch, batches):
        for name, key, value in checked:
            if key is None:
                missing.append(name)
            else:
                verified[key] = value
    if progress:
        print(f'官方资源校验 {len(rows)}/{len(rows)}', flush=True)
    return rows, fingerprint, missing, verified


def prepare_official_update(cn):
    """Repair indexes or request the client's own resource supplementation."""
    print('核对全部官方资源包及更新索引……', flush=True)
    rows, fingerprint, missing, verified = audit_official_bundles(cn, progress=True)
    ensure_closed()
    if digest(cn / 'Persistent_Store/ss_win.mani') != fingerprint:
        raise RuntimeError('检查期间官方清单发生变化，请重试。')
    if missing:
        path = cn / 'prefs.dat'
        if not path.is_file():
            raise RuntimeError('缺少 prefs.dat，请使用游戏内资源修复。')
        data = path.read_bytes()
        key = b'RESOURCE_SUPPLEMENT_MODE_ENABLE:'
        lines, seen = [], False
        for line in data.splitlines(keepends=True):
            if line.removeprefix(b'\xef\xbb\xbf').startswith(key):
                if seen:
                    raise RuntimeError('资源补全设置重复，请使用游戏内资源修复。')
                prefix = b'\xef\xbb\xbf' if line.startswith(b'\xef\xbb\xbf') else b''
                ending = b'\r\n' if line.endswith(b'\r\n') else b'\n' if line.endswith(b'\n') else b''
                line = prefix + key + b'1' + ending
                seen = True
            lines.append(line)
        result = b''.join(lines)
        if not seen:
            ending = b'\r\n' if b'\r\n' in data else b'\n'
            result += (ending if result and not result.endswith(b'\n') else b'') + key + b'1' + ending
        write_client_bytes(path, result)
        print(f'缺少或损坏的官方资源包 {len(missing)} 个：' + '、'.join(missing[:8]), flush=True)
        print('已安排官方资源补全。请启动国服完成下载和更新（可能较大），完成前不能重新替换。', flush=True)
        return
    # An intact file without a correct path index is still unusable as a diff base.
    path = cn / 'file_versions.dat'
    data = path.read_bytes() if path.exists() else b''
    output, seen = [], set()
    for line in data.splitlines(keepends=True):
        key = line.rstrip(b'\r\n').partition(b'|')[0]
        if key in verified:
            if key in seen:
                continue
            seen.add(key)
            value = line.rstrip(b'\r\n').partition(b'|')[2]
            if value.lower().zfill(32) != verified[key]:
                line = key + b'|' + verified[key] + b'\n'
        output.append(line)
    for key, value in verified.items():
        if key not in seen:
            if output and not output[-1].endswith(b'\n'):
                output.append(b'\n')
            output.append(key + b'|' + value + b'\n')
    write_client_bytes(path, b''.join(output))
    print(f'全部 {len(rows)} 个官方资源包及索引检查通过。', flush=True)
    if client_values(cn / 'prefs.dat').get('RESOURCE_SUPPLEMENT_MODE_ENABLE', '0') != '0':
        print('仍有待执行的资源补全，请先启动国服完成修复和更新。', flush=True)


def require_resources_ready(cn):
    if client_values(cn / 'prefs.dat').get('RESOURCE_SUPPLEMENT_MODE_ENABLE', '0') != '0':
        raise RuntimeError('国服已安排资源补全，请先启动国服完成修复和更新，再一键替换。')


def restore(cn, prepare_update=False):
    state = read_state()
    if not state:
        # Older versions archived incomplete recoveries. Permit a scoped retry.
        history = ROOT / 'backups/history'
        for record in sorted(history.glob('*.json'), reverse=True):
            previous = json.loads(record.read_text(encoding='utf-8'))
            if previous.get('cn') != str(cn):
                continue
            count = recover_update_bases(cn, previous)
            index_count = restore_file_index_entries(cn, previous)
            if prepare_update:
                prepare_official_update(cn)
            else:
                check_restored_bases(cn, previous)
            print(f'当前无已应用替换；补回 {count} 个原件、{index_count} 条索引。', flush=True)
            return
        if prepare_update:
            prepare_official_update(cn)
        print('没有待恢复的替换记录或历史备份。', flush=True)
        return
    if state['cn'] != str(cn):
        raise RuntimeError('备份属于另一国服目录，停止恢复。')
    restored, preserved = 0, []
    print('校验恢复备份……', flush=True)
    # Validate every backup before restoring any file.
    def check_backup(e):
        b = safe(ROOT / 'backups/objects', e['original'])
        if not b.is_file() or digest(b) != e['original']:
            raise RuntimeError('备份损坏，停止恢复：' + e['path'])
    snapshots = state.get('client_state', [])
    backups = {e['original']: e for e in state['entries'] + snapshots if e['original']}
    io_map(check_backup, backups.values())
    print('核对原件、切换副本与官方更新状态……', flush=True)
    _, current_rows, current_manifest = manifest(cn)
    prefs_snapshot = next((e for e in snapshots if e['path'] == 'prefs.dat'), None)
    old_prefs = client_values(safe(ROOT / 'backups/objects', prefs_snapshot['original'])) if prefs_snapshot else {}
    new_prefs = client_values(cn / 'prefs.dat')
    no_update = (current_manifest == state['fingerprints'][0] and prefs_snapshot
                 and old_prefs.get('LOCAL_BIN_DIFF_PATCH_RESOURCE_VERSION') == new_prefs.get('LOCAL_BIN_DIFF_PATCH_RESOURCE_VERSION')
                 and old_prefs.get('PACKAGE_TAGS') == new_prefs.get('PACKAGE_TAGS'))
    # Resolve all journal paths before the first move. Only an interrupted
    # switch or a later update needs the extra pass against the latest manifest.
    targets = [(e, safe(cn, e['path'])) for e in state['entries']]
    missing = [(e, p) for e, p in targets if e['original'] and not p.exists()]
    if missing:
        for e, p in missing:
            if not e.get('switch') or p.exists():
                continue
            parked = safe(cn, slot_prefix(e['path']) + 'original')
            row = current_rows.get(Path(e['path']).name)
            if parked.is_file() and (no_update or (row and parked.stat().st_size == row['size']
                                                   and digest(parked, 'md5') == row['md5'])):
                restore_entry(cn, e)
                restored += 1
        restored += recover_update_bases(cn, state)
    for e, p in targets:
        current = digest(p) if p.is_file() else None
        if current == e['patched']:
            restore_entry(cn, e)
            restored += 1
        elif current != e['original']:
            preserved.append(e['path'])
    # Return to the exact pre-replacement state, never regenerate client data.
    # A newer official update or a changed language package must be retained.
    now = client_values(cn / 'prefs.dat')
    try:
        patch_not_advanced = (int(now.get('LOCAL_BIN_DIFF_PATCH_RESOURCE_VERSION', '0'))
                              <= int(old_prefs.get('LOCAL_BIN_DIFF_PATCH_RESOURCE_VERSION', '0')))
    except ValueError:
        patch_not_advanced = False
    mani = cn / 'Persistent_Store/ss_win.mani'
    can_restore_state = (not preserved and snapshots
                         and now.get('RESOURCE_SUPPLEMENT_MODE_ENABLE', '0') == '0'
                         and mani.is_file() and digest(mani) == state['fingerprints'][0]
                         and now.get('PACKAGE_TAGS') == old_prefs.get('PACKAGE_TAGS')
                         and patch_not_advanced)
    if can_restore_state:
        for e in snapshots:
            atomic_copy(safe(ROOT / 'backups/objects', e['original']), safe(cn, e['path']))
        print('客户端缓存与版本记录已按替换前的原始字节恢复。', flush=True)
    elif snapshots:
        print('检测到后续更新或客户端状态变化，保留当前客户端记录。', flush=True)
        restore_file_index_entries(cn, state)
    # Automatic/internal rollback stays strict. Explicit restore may hand missing
    # official bundles to the client's repair after artwork has been withdrawn.
    if prepare_update:
        prepare_official_update(cn)
    else:
        check_restored_bases(cn, state)
    stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')
    save_json(ROOT / f'backups/history/{stamp}.json', dict(state, restored=restored, preserved_updates=preserved))
    STATE.unlink()
    print(f'美术替换已撤销：{restored} 个文件；保留更新器或其他程序改动的文件 {len(preserved)} 个。', flush=True)


def inspect_bundle(p):
    import UnityPy
    env = UnityPy.load(str(p))
    if not env.assets:
        raise RuntimeError('无法解析资源包：' + p.name)
    ab = next(o for o in env.objects if o.type.name == 'AssetBundle')
    tree = ab.read_typetree()
    return env, ab, tree


def save_bundle(bundle):
    # UnityPy's "lz4" uses LZ4HC level 9 by default. Ordinary LZ4 has the same
    # lossless block format and avoids spending seconds recompressing textures.
    import lz4.block
    from UnityPy.helpers import CompressionHelper
    previous = CompressionHelper.COMPRESSION_MAP[2]
    CompressionHelper.COMPRESSION_MAP[2] = lambda data: lz4.block.compress(
        data, mode='fast', acceleration=1, store_size=False)
    try:
        return bundle.save(packer='lz4')
    finally:
        CompressionHelper.COMPRESSION_MAP[2] = previous


def normalize_art_path(path):
    """Normalize region folders and whitespace immediately before extensions."""
    return '/'.join(re.sub(r'\s+(?=\.|$)', '', part) for part in path.split('/')).replace('/cen/', '/noncen/')


def normalized_entries(entries):
    result = {}
    for path, value in entries.items():
        key = normalize_art_path(path)
        if key in result and result[key][0] != path:
            raise RuntimeError('日服公开路径归一后存在歧义：' + path)
        result[key] = (path, value)
    return result


def verify_texture_patch(ce, ct, output, changed, unchanged, extra_objects=None):
    output.write_bytes(save_bundle(ce.file))
    ve, _, vt = inspect_bundle(output)
    actual = {o.path_id: o for o in ve.objects}
    if vt != ct or set(actual) != {o.path_id for o in ce.objects}:
        raise RuntimeError('贴图补丁改变对象集合或公开入口：' + output.name)
    for path_id, expected in unchanged.items():
        if hashlib.sha256(actual[path_id].get_raw_data()).hexdigest() != expected:
            raise RuntimeError('贴图补丁改变非目标对象：' + output.name)
    for path_id, expected in (extra_objects or {}).items():
        if hashlib.sha256(actual[path_id].get_raw_data()).hexdigest() != expected:
            raise RuntimeError('剧情Sprite保存校验失败：' + output.name)
    for entry in changed:
        a = actual[entry['id']].read()
        if [a.m_Width, a.m_Height] != entry['size'] or hashlib.sha256(a.get_image_data()).hexdigest() != entry['image_sha256']:
            raise RuntimeError('贴图补丁图像保存校验失败：' + output.name)


def patch_cover_textures(cp, jpfile, output, texture_pattern=COVER_TEXTURE):
    """Keep the CN UI bundle and replace only matched artwork texture payloads."""
    from PIL import Image
    ce, _, ct = inspect_bundle(cp)
    je, _, jt = inspect_bundle(jpfile)
    if len(ce.assets) != 1 or len(je.assets) != 1 or ce.assets[0].unity_version != je.assets[0].unity_version:
        raise RuntimeError('招募封面资源格式不兼容：' + cp.name)
    cnobjects = {o.path_id: o for o in ce.objects}
    jpobjects = {o.path_id: o for o in je.objects}
    # Sprite and Texture2D can share the same container path; keep the texture entry.
    jpkeys = {path: info for path, info in jt['m_Container']
              if info['asset']['m_FileID'] == 0
              and jpobjects.get(info['asset']['m_PathID']) is not None
              and jpobjects[info['asset']['m_PathID']].type.name == 'Texture2D'}
    unchanged = {o.path_id: hashlib.sha256(o.get_raw_data()).hexdigest() for o in ce.objects}
    changed, ignored = [], []
    for path, info in ct['m_Container']:
        # Localized labels and prefabs are deliberately not copied.
        if not texture_pattern.fullmatch(path) or re.search(r'(?:lang|title|text|logo)|_(?:cn|jp|en)(?:_|\.|$)', Path(path).name):
            continue
        ptr = info['asset']
        other = jpkeys.get(path, {}).get('asset')
        if ptr['m_FileID'] != 0 or not other or other['m_FileID'] != 0:
            continue
        co, jo = cnobjects.get(ptr['m_PathID']), jpobjects.get(other['m_PathID'])
        if co is None or jo is None or co.type.name != 'Texture2D' or jo.type.name != 'Texture2D':
            continue
        if co.path_id not in unchanged:
            continue
        c, j = co.read(), jo.read()
        cb, jb = bytes(c.get_image_data()), bytes(j.get_image_data())
        layout = ('m_Width', 'm_Height', 'm_TextureFormat', 'm_MipCount', 'm_ColorSpace')
        same_layout = all(getattr(c, k, None) == getattr(j, k, None) for k in layout)
        if same_layout and cb == jb:
            continue
        # A radically different canvas may be a different asset despite its name.
        ratio = (c.m_Width / c.m_Height) / (j.m_Width / j.m_Height)
        if not 0.98 <= ratio <= 1.02:
            ignored.append({'path': path, 'reason': '两服画布比例不兼容'})
            continue
        original_size = (c.m_Width, c.m_Height)
        if same_layout:
            c.image_data = jb
            if c.m_StreamData is not None:
                c.m_StreamData.path, c.m_StreamData.offset, c.m_StreamData.size = '', 0, 0
        else:
            pixels = j.image
            if pixels.size != original_size:
                pixels = pixels.resize(original_size, Image.Resampling.LANCZOS)
            c.set_image(pixels, target_format=c.m_TextureFormat, mipmap_count=c.m_MipCount or 1)
        c.save()
        changed.append({'path': path, 'id': co.path_id, 'size': list(original_size),
                        'image_sha256': hashlib.sha256(c.get_image_data()).hexdigest(),
                        'resized': original_size != (j.m_Width, j.m_Height)})
        del unchanged[co.path_id]
    if not changed:
        return None
    verify_texture_patch(ce, ct, output, changed, unchanged)
    return {'textures': changed, 'ignored_textures': ignored,
            'deps': [d + '.unity3d' for d in ct['m_Dependencies']]}


def patch_story_atlas(cp, jpfile, output):
    """Keep CN story objects and dependencies; transplant compatible atlas artwork."""
    ce, _, ct = inspect_bundle(cp)
    je, _, _ = inspect_bundle(jpfile)
    if len(ce.assets) != 1 or len(je.assets) != 1:
        return None
    cf, jf = ce.assets[0], je.assets[0]
    if cf.unity_version != jf.unity_version or [x.path for x in cf.externals] != [x.path for x in jf.externals]:
        return None
    def inventory(env):
        objects, names = {}, {}
        for obj in env.objects:
            if obj.type.name not in ('Texture2D', 'Sprite', 'SpriteAtlas'):
                continue
            tree = obj.read_typetree()
            name = tree['m_Name']
            if obj.type.name == 'Texture2D':
                if not name.startswith('sactx-'):
                    return None
                name = re.sub(r'-[0-9a-f]{8}$', '', name)
            key = (obj.type.name, name)
            if key in objects:
                return None
            objects[key] = obj
            names[obj.path_id] = key
        return objects, names
    ci, ji = inventory(ce), inventory(je)
    if ci is None or ji is None or not ci[0] or set(ci[0]) != set(ji[0]):
        return None
    co, cnames = ci
    jo, jnames = ji
    def normalized_tree(value, names):
        if isinstance(value, dict):
            if value.get('m_FileID') == 0 and value.get('m_PathID') in names:
                return names[value['m_PathID']]
            return {k: normalized_tree(v, names) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [normalized_tree(v, names) for v in value]
        return value
    meshes, payloads = [], []
    mesh_fields = ('m_IndexBuffer', 'm_SubMeshes', 'm_VertexData')
    for key, obj in co.items():
        other = jo[key]
        ctree, jtree = obj.read_typetree(), other.read_typetree()
        if key[0] == 'Texture2D':
            c, j = obj.read(), other.read()
            layout = ('m_Width', 'm_Height', 'm_TextureFormat', 'm_MipCount', 'm_ColorSpace')
            if any(getattr(c, field, None) != getattr(j, field, None) for field in layout):
                return None
            cb, jb = bytes(c.get_image_data()), bytes(j.get_image_data())
            if cb != jb:
                payloads.append((obj, c, jb))
            continue
        clean_c, clean_j = normalized_tree(ctree, cnames), normalized_tree(jtree, jnames)
        if clean_c == clean_j:
            continue
        # Atlas UVs, packing, sprite pivots and references must already agree.
        if key[0] != 'Sprite' or 'm_RD' not in ctree or 'm_RD' not in jtree:
            return None
        for field in mesh_fields:
            if field not in ctree['m_RD'] or field not in jtree['m_RD']:
                return None
            clean_c['m_RD'][field] = copy.deepcopy(clean_j['m_RD'][field])
            ctree['m_RD'][field] = copy.deepcopy(jtree['m_RD'][field])
        if clean_c != clean_j:
            return None
        meshes.append((obj, ctree))
    if not payloads:
        return None
    unchanged = {o.path_id: hashlib.sha256(o.get_raw_data()).hexdigest() for o in ce.objects}
    changed, mesh_hashes = [], {}
    for obj, c, payload in payloads:
        c.image_data = payload
        if c.m_StreamData is not None:
            c.m_StreamData.path, c.m_StreamData.offset, c.m_StreamData.size = '', 0, 0
        c.save()
        changed.append({'name': c.m_Name, 'id': obj.path_id, 'size': [c.m_Width, c.m_Height],
                        'image_sha256': hashlib.sha256(payload).hexdigest()})
        del unchanged[obj.path_id]
    for obj, tree in meshes:
        payload = obj.save_typetree(tree)
        mesh_hashes[obj.path_id] = hashlib.sha256(payload).hexdigest()
        del unchanged[obj.path_id]
    verify_texture_patch(ce, ct, output, changed, unchanged, mesh_hashes)
    return {'textures': changed, 'updated_sprite_meshes': len(meshes),
            'deps': [d + '.unity3d' for d in ct['m_Dependencies']]}


def object_references(value):
    if isinstance(value, dict):
        if 'm_FileID' in value and 'm_PathID' in value:
            if value['m_PathID']:
                yield value
        else:
            for child in value.values():
                yield from object_references(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            yield from object_references(child)


def preserve_npc_motions(name, ce, ct, je, jt, missing):
    """Retain actual CN-only motions when they are compatible with the JP model."""
    norm = normalize_art_path
    pattern = r'^assets/assetbundles/actor2d_l2d/cen/npc/\d+/live2d/mtn/[a-z0-9_]+\.(?:anim|fade\.asset|motion3\.json)$'
    if not name.startswith('npc_l2d_') or not all(re.fullmatch(pattern, p) for p in missing):
        return None
    if len(ce.assets) != 1 or len(je.assets) != 1:
        return None
    cf, jf = ce.assets[0], je.assets[0]
    if cf.unity_version != jf.unity_version or [e.path for e in cf.externals] != [e.path for e in jf.externals]:
        return None
    ck, jk = dict(ct['m_Container']), dict(jt['m_Container'])
    sources, trees, type_indices = {}, {}, {}
    for path in missing:
        ptr = ck[path]['asset']
        if ptr['m_FileID'] != 0 or ptr['m_PathID'] in jf.objects:
            return None
        obj = cf.objects[ptr['m_PathID']]
        if obj.type.name not in ('AnimationClip', 'TextAsset', 'MonoBehaviour'):
            return None
        tree = obj.read_typetree()
        if obj.type.name == 'MonoBehaviour' and 'ParameterIds' not in tree:
            return None
        compatible = [i for i, typ in enumerate(jf.types)
                      if typ.class_id == obj.serialized_type.class_id
                      and typ.old_type_hash == obj.serialized_type.old_type_hash
                      and typ.script_id == obj.serialized_type.script_id]
        if len(compatible) != 1:
            return None
        sources[obj.path_id], trees[obj.path_id], type_indices[obj.path_id] = obj, tree, compatible[0]
    # Curves may only target parameters already used by the JP model's own motions.
    jp_params, jp_paths = set(), set()
    for obj in je.objects:
        if obj.type.name == 'MonoBehaviour':
            jp_params.update(obj.read_typetree().get('ParameterIds', []))
        elif obj.type.name == 'AnimationClip':
            jp_paths.update(c['path'] for c in obj.read_typetree().get('m_FloatCurves', []))
    def reference_ok(ptr):
        pid = ptr['m_PathID']
        if not pid:
            return True
        if ptr['m_FileID'] != 0:
            return False
        return pid in sources or (pid in jf.objects and pid in cf.objects
                                  and cf.objects[pid].get_raw_data() == jf.objects[pid].get_raw_data())
    for tree in trees.values():
        if not set(tree.get('ParameterIds', [])).issubset(jp_params):
            return None
        if not {c['path'] for c in tree.get('m_FloatCurves', [])}.issubset(jp_paths):
            return None
        if not all(reference_ok(p) for p in object_references(tree)):
            return None
    list_updates = []
    imported_fades = {pid for pid, tree in trees.items() if 'ParameterIds' in tree}
    for path, info in ct['m_Container']:
        if not path.endswith('.fademotionlist.asset'):
            continue
        other = jk.get(norm(path))
        if not other:
            return None
        cobj, jobj = cf.objects[info['asset']['m_PathID']], jf.objects[other['asset']['m_PathID']]
        ctree, jtree = cobj.read_typetree(), jobj.read_typetree()
        fade_ptrs, instance_ids = ctree.get('CubismFadeMotionObjects', []), ctree.get('MotionInstanceIds', [])
        if len(fade_ptrs) != len(instance_ids):
            return None
        copied = set()
        for ptr, instance_id in zip(fade_ptrs, instance_ids):
            if ptr['m_PathID'] in imported_fades:
                if instance_id in jtree['MotionInstanceIds']:
                    return None
                jtree['MotionInstanceIds'].append(instance_id)
                jtree['CubismFadeMotionObjects'].append(copy.deepcopy(ptr))
                copied.add(ptr['m_PathID'])
        if copied:
            list_updates.append((jobj, jtree, copied))
    if imported_fades != set().union(*(v[2] for v in list_updates)):
        return None
    additions = []
    for path in missing:
        info = copy.deepcopy(ck[path])
        preload = copy.deepcopy(ct['m_PreloadTable'][info['preloadIndex']:info['preloadIndex'] + info['preloadSize']])
        if len(preload) != info['preloadSize'] or not all(reference_ok(p) for p in preload):
            return None
        additions.append((path, info, preload))
    # All validation is complete before mutating the in-memory JP bundle.
    for pid, obj in sources.items():
        cloned = copy.copy(obj)
        cloned.assets_file = jf
        cloned.type_id = type_indices[pid]
        cloned.serialized_type = jf.types[cloned.type_id]
        cloned.data = obj.get_raw_data()
        jf.objects[pid] = cloned
    for jobj, tree, _ in list_updates:
        jobj.save_typetree(tree)
    for path, info, preload in additions:
        info['preloadIndex'] = len(jt['m_PreloadTable'])
        jt['m_PreloadTable'].extend(preload)
        jt['m_Container'].append((norm(path), info))
    return [{'path': path, 'id': ck[path]['asset']['m_PathID'],
             'sha256': hashlib.sha256(sources[ck[path]['asset']['m_PathID']].get_raw_data()).hexdigest()}
            for path in missing]


def build_bundle(job):
    name, cp, jpfile, jp, cr, output = job
    cp, jpfile, jp, output = map(Path, (cp, jpfile, jp, output))
    plan, skipped, dependencies = {}, {}, {}
    norm = normalize_art_path
    if COVER.fullmatch(name) or name in UI_ART:
        details = patch_cover_textures(cp, jpfile, output, UI_ART.get(name, COVER_TEXTURE))
        if details:
            plan[name] = dict(details, output=str(output), source=str(jpfile.relative_to(jp)),
                              aliases=0, sha256=digest(output), mode='国服界面仅替换美术贴图')
            print(f"界面美术 {name}：替换 {len(details['textures'])} 张贴图，其他对象保持国服。", flush=True)
        return plan.get(name), skipped.get(name), dependencies
    ce, ca, ct = inspect_bundle(cp)
    je, ja, jt = inspect_bundle(jpfile)
    dependencies = {d + '.unity3d': d + '.unity3d' in cr for d in jt['m_Dependencies']}
    if name.startswith('char_avg_2d_') and any(d + '.unity3d' not in cr for d in jt['m_Dependencies']):
        details = patch_story_atlas(cp, jpfile, output)
        if details:
            dependencies.update({d: d in cr for d in details['deps']})
            unlisted = [d for d in details['deps'] if d not in cr]
            details['deps'] = [d for d in details['deps'] if d in cr]
            plan[name] = dict(details, output=str(output), source=str(jpfile.relative_to(jp)),
                              aliases=0, sha256=digest(output), mode='保留国服剧情对象、依赖及图集布局',
                              preserved_cn_unlisted_dependencies=unlisted)
            print(f"剧情图集 {name}：替换 {len(details['textures'])} 张贴图，适配 {details['updated_sprite_meshes']} 个Sprite网格。", flush=True)
            del ce, ca, ct, je, ja, jt
            return plan.get(name), skipped.get(name), dependencies
    cnkeys, jpkeys = dict(ct['m_Container']), dict(jt['m_Container'])
    normalized = normalized_entries(jpkeys)
    missing = [k for k in cnkeys if norm(k) not in normalized]
    preserved_motions = preserve_npc_motions(name, ce, ct, je, jt, missing) if missing else None
    if preserved_motions:
        jpkeys = dict(jt['m_Container'])
        normalized = normalized_entries(jpkeys)
        missing = [k for k in cnkeys if norm(k) not in normalized]
        print(f'{name}：保留 {len(preserved_motions)} 个兼容国服动作资源，采用日服美术。', flush=True)
    # Never guess substitute motions or silently drop CN public entry points.
    if missing:
        # Region-only banners must not block unrelated character portraits.
        # Keep every CN entry, Sprite and non-portrait object in this bundle.
        if ICON.fullmatch(name):
            details = patch_cover_textures(cp, jpfile, output, ICON_PORTRAIT)
            if details:
                plan[name] = dict(details, output=str(output), source=str(jpfile.relative_to(jp)),
                                  aliases=0, sha256=digest(output), mode='保留国服图标包，仅替换角色头像和卡面')
                print(f"角色图标 {name}：替换 {len(details['textures'])} 张贴图，保留国服独有入口。", flush=True)
                del ce, ca, ct, je, ja, jt
                return plan.get(name), skipped.get(name), dependencies
        skipped[name] = {'reason': '日服缺少国服公开资源入口', 'missing': missing}
        return plan.get(name), skipped.get(name), dependencies
    if sorted(a.name for a in ce.assets) != sorted(a.name for a in je.assets):
        skipped[name] = {'reason': '两服资源内部标识不一致'}
        return plan.get(name), skipped.get(name), dependencies
    if any(a.unity_version != b.unity_version for a, b in zip(ce.assets, je.assets)):
        raise RuntimeError('两服 Unity 资源格式版本不一致：' + name)
    aliases = 0
    for k in cnkeys:
        if k not in jpkeys:
            jt['m_Container'].append((k, copy.deepcopy(normalized[norm(k)][1])))
            aliases += 1
    if aliases or preserved_motions:
        jp_object_hashes = {o.path_id: hashlib.sha256(o.data if o.data is not None else o.get_raw_data()).hexdigest()
                            for o in je.objects if o.path_id != ja.path_id}
        jt['m_Container'].sort(key=lambda pair: pair[0])
        ja.save_typetree(jt)
        output.write_bytes(save_bundle(je.file))
        ve, va, vt = inspect_bundle(output)
        if not set(cnkeys).issubset(dict(vt['m_Container'])):
            raise RuntimeError('国服资源路径兼容校验失败：' + name)
        saved = {o.path_id: o for o in ve.objects}
        if set(saved) != {o.path_id for o in je.objects} or any(
                hashlib.sha256(saved[pid].get_raw_data()).hexdigest() != sha
                for pid, sha in jp_object_hashes.items()):
            raise RuntimeError('路径兼容补丁改变日服模型或其他对象：' + name)
        if preserved_motions:
            for motion in preserved_motions:
                if hashlib.sha256(saved[motion['id']].get_raw_data()).hexdigest() != motion['sha256']:
                    raise RuntimeError('国服补充动作保存校验失败：' + name)
        del ve, va, vt
    else:
        output = jpfile
    deps = [x + '.unity3d' for x in jt['m_Dependencies']]
    # A new dependency absent from CN's manifest can break runtime loading.
    if any(d not in cr for d in deps):
        skipped[name] = {'reason': '日服依赖包在国服资源清单中缺失'}
        return plan.get(name), skipped.get(name), dependencies
    plan[name] = {'output': str(output), 'source': str(jpfile.relative_to(jp)),
                  'aliases': aliases, 'deps': deps, 'sha256': digest(output),
                  'preserved_cn_motions': preserved_motions or [], 'direct': output == jpfile}
    del ce, ca, ct, je, ja, jt
    return plan.get(name), skipped.get(name), dependencies


def valid_bundle_output(item, jp):
    try:
        output = Path(item['output']).resolve()
        if item.get('direct'):
            source = safe(jp, item['source'])
            if output != source or source not in [p.resolve() for p in layers(jp, source.name)]:
                return False
        elif not output.is_relative_to((ROOT / '.work').resolve()):
            return False
        return output.is_file() and digest(output) == item['sha256']
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        return False


def run_bundle_job(job):
    sources = [Path(job[1]), Path(job[2])]
    before = [hash_key(p) for p in sources]
    item, skipped, dependencies = build_bundle(job)
    if before != [hash_key(p) for p in sources]:
        raise RuntimeError('生成补丁期间源文件发生变化：' + job[0])
    hashes = []
    if item:
        output = Path(item['output'])
        if digest(output) != item['sha256']:
            raise RuntimeError('补丁生成后内容发生变化：' + job[0])
        key = hash_key(output)
        hashes.append((key, HASH_CACHE[key]))
    # Release Unity object cycles between jobs, after build_bundle's frame ends.
    gc.collect()
    return item, skipped, dependencies, hashes


def run_bundle_jobs(jobs):
    if len(jobs) < 2:
        return list(map(run_bundle_job, jobs))
    workers = min(8, max(1, (os.cpu_count() or 2) // 2), len(jobs))
    if os.name == 'nt':
        class MemoryStatus(ctypes.Structure):
            _fields_ = [('length', ctypes.c_ulong), ('load', ctypes.c_ulong)] + [
                (name, ctypes.c_ulonglong) for name in
                ('total', 'available', 'page_total', 'page_available', 'virtual_total', 'virtual_available', 'extended')]
        status = MemoryStatus()
        status.length = ctypes.sizeof(status)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            workers = min(workers, max(1, (status.available - 1024 ** 3) // (768 * 1024 ** 2)))
    print(f'并行生成 {len(jobs)} 个新补丁（{workers} 个工作进程）……', flush=True)
    # Start large jobs first so a large UI bundle does not become a serial tail.
    ordered = sorted(enumerate(jobs), key=lambda pair:
                     sum(Path(path).stat().st_size for path in pair[1][1:3]), reverse=True)
    results = [None] * len(jobs)
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for (index, _), result in zip(ordered, pool.map(run_bundle_job, [job for _, job in ordered])):
            results[index] = result
    return results


def incremental_bundles(cn, jp, cr, jr, names):
    """Cache individual analyses by both source contents, not whole-manifest hash."""
    recipe = digest(Path(__file__))
    folder = ROOT / '.work/bundles'
    folder.mkdir(parents=True, exist_ok=True)
    manifest_names = frozenset(cr)

    def prepare(name):
        # Source validation remains mandatory even when reusing analysis.
        cp, jpfile = original(cn, name, cr[name]), original(jp, name, jr[name])
        key = hashlib.sha256(json.dumps([recipe, name, cr[name], jr[name]],
                                       sort_keys=True).encode()).hexdigest()
        record_path = folder / (key + '.json')
        try:
            record = json.loads(record_path.read_text(encoding='utf-8'))
            item, skipped = record['bundle'], record['skipped']
            dependencies = record['dependencies']
            valid = (record['key'] == key and isinstance(dependencies, dict)
                     and all(isinstance(present, bool) and (dep in cr) == present
                             for dep, present in dependencies.items())
                     and (item is None or isinstance(item, dict))
                     and (skipped is None or isinstance(skipped, dict)))
            if valid and item and item.get('direct'):
                item['source'], item['output'] = str(jpfile.relative_to(jp)), str(jpfile)
            if valid and (item is None or valid_bundle_output(item, jp)):
                return name, key, record_path, None, (item, skipped, dependencies, [])
        except (OSError, ValueError, KeyError, TypeError):
            pass
        # A fresh output avoids overwriting any artifact referenced by an older
        # validated plan when a cache entry is missing or damaged.
        output = folder / (key + '-' + uuid.uuid4().hex + '.unity3d')
        job = (name, str(cp), str(jpfile), str(jp), manifest_names, str(output))
        return name, key, record_path, job, None

    prepared = io_map(prepare, names)
    pending = [entry for entry in prepared if entry[3] is not None]
    results = iter(run_bundle_jobs([entry[3] for entry in pending]))
    plan, skipped = {}, {}
    for name, key, record_path, job, cached in prepared:
        item, rejection, dependencies, hashes = next(results) if job else cached
        for file_key, values in hashes:
            if hash_key(Path(file_key[0])) != tuple(file_key):
                raise RuntimeError('补丁工作进程结束后文件发生变化：' + name)
            remember_hashes(tuple(file_key), values)
        if job:
            save_json(record_path, {'key': key, 'bundle': item, 'skipped': rejection,
                                    'dependencies': dependencies}, compact=True)
        if item:
            plan[name] = item
        if rejection:
            skipped[name] = rejection
    print(f'美术补丁：复用 {len(prepared) - len(pending)} 个，重新处理 {len(pending)} 个。', flush=True)
    return plan, skipped


def build_loading_index(source, plan, output):
    # Retain the CN loading index; add only dependencies needed by selected artwork.
    # Copying the JP index wholesale would also change unrelated CN game resources.
    we, wa, wt = inspect_bundle(source)
    mo = next(o for o in we.objects if o.type.name == 'AssetBundleManifest')
    mt = mo.read_typetree()
    before = copy.deepcopy(mt)
    name_to_id = {n: i for i, n in mt['AssetBundleNames']}
    infos = dict(mt['AssetBundleInfos'])
    changed_ids = set()
    for n, p in plan.items():
        idx = name_to_id[n.removesuffix('.unity3d')]
        deps = {name_to_id[d.removesuffix('.unity3d')] for d in p['deps']}
        deps.update(infos[idx]['AssetBundleDependencies'])
        if deps != set(infos[idx]['AssetBundleDependencies']):
            infos[idx]['AssetBundleDependencies'] = sorted(deps)
            changed_ids.add(idx)
    if changed_ids:
        for idx, entry in before['AssetBundleInfos']:
            if idx not in changed_ids and entry != infos[idx]:
                raise RuntimeError('无关资源的加载索引发生变化，停止。')
        mo.save_typetree(mt)
        output.write_bytes(save_bundle(we.file))
        ve, _, _ = inspect_bundle(output)
        actual = next(o for o in ve.objects if o.type.name == 'AssetBundleManifest').read_typetree()
        if actual != mt:
            raise RuntimeError('美术依赖索引保存校验失败。')
        return {'output': str(output), 'source': '国服美术加载索引局部兼容',
                               'aliases': 0, 'deps': [], 'sha256': digest(output),
                               'updated_art_dependencies': len(changed_ids)}
    return None


def loading_index(cn, rows, plan):
    # Index bytes depend on the original CN index and selected dependencies,
    # not image payloads or unrelated manifest/version changes.
    source = original(cn, 'win.unity3d', rows['win.unity3d'])
    dependencies = {name: sorted(set(item['deps'])) for name, item in plan.items()}
    key = hashlib.sha256(json.dumps([digest(Path(__file__)), rows['win.unity3d'], dependencies],
                                   sort_keys=True).encode()).hexdigest()
    folder = ROOT / '.work/indexes'
    folder.mkdir(parents=True, exist_ok=True)
    cache = folder / (key + '.json')
    try:
        record = json.loads(cache.read_text(encoding='utf-8'))
        item = record['bundle']
        if record['key'] == key and (item is None or (
                isinstance(item, dict) and not item.get('direct') and valid_bundle_output(item, cn))):
            return item
    except (OSError, ValueError, KeyError, TypeError):
        pass
    output = folder / (key + '-' + uuid.uuid4().hex + '.unity3d')
    item = build_loading_index(source, plan, output)
    save_json(cache, {'key': key, 'bundle': item}, compact=True)
    return item


def build_plan(cn, jp):
    cm, cr, ch = manifest(cn)
    jm, jr, jh = manifest(jp)
    for k in ('CLIENT_VER', 'GAME_VER'):
        if cm[k] != jm[k]:
            raise RuntimeError(f'两服 {k} 不一致（国服 {cm[k]} / 日服 {jm[k]}），未替换；请同步更新。')
    print(f"客户端 {cm['CLIENT_VER']}，资源 {cm['GAME_VER']}；核对美术资源……", flush=True)
    names = sorted(n for n in cr.keys() & jr.keys() if (ART.match(n) or COVER.fullmatch(n) or n in UI_ART) and cr[n] != jr[n])
    plan, skipped = incremental_bundles(cn, jp, cr, jr, names)
    # Remove entire dependent groups when one of their replacement bundles is unsafe.
    while True:
        rejected = [n for n, p in plan.items() if any(d in skipped for d in p['deps'])]
        if not rejected:
            break
        for n in rejected:
            skipped[n] = {'reason': '依赖已跳过的不兼容美术包'}
            del plan[n]
    index = loading_index(cn, cr, plan)
    if index:
        plan['win.unity3d'] = index
    report = {'versions': {'cn': cm, 'jp': jm}, 'fingerprints': [ch, jh], 'recipe': digest(Path(__file__)),
              'bundles': plan, 'skipped': skipped,
              'scope': '角色立绘、剧情图集、Live2D、NPC、秘纹、CG、图标、招募封面及星塔手册美术贴图；保留国服脚本、配置表、语音、界面对象和程序'}
    save_json(ROOT / 'reports/latest.json', report)
    print(f"计划：{len(plan) - int('win.unity3d' in plan)} 个美术包，{int('win.unity3d' in plan)} 个局部兼容索引；跳过 {len(skipped)} 个不兼容包。", flush=True)
    for n, entry in skipped.items():
        print('跳过 ' + n + '：' + entry['reason'], flush=True)
    return report


def reusable_plan(cn, jp):
    cache = ROOT / '.work/validated-plan.json'
    cm, cr, ch = manifest(cn)
    jm, jr, jh = manifest(jp)
    if cache.is_file():
        try:
            report = json.loads(cache.read_text(encoding='utf-8'))
            valid = (report['fingerprints'] == [ch, jh]
                     and report['recipe'] == digest(Path(__file__)))
            if valid:
                names = [name for name in cr.keys() & jr.keys()
                         if (ART.match(name) or COVER.fullmatch(name) or name in UI_ART) and cr[name] != jr[name]]
                def check_source(name):
                    original(cn, name, cr[name])
                    original(jp, name, jr[name])
                io_map(check_source, names)
                original(cn, 'win.unity3d', cr['win.unity3d'])
                valid = all(io_map(lambda item: valid_bundle_output(item, jp), report['bundles'].values()))
            if valid:
                print('复用已验证美术补丁，源文件与补丁内容校验通过。', flush=True)
                return report
        except (KeyError, ValueError, OSError):
            pass
    report = build_plan(cn, jp)
    save_json(cache, report)
    return report


def verify(cn, verbose=True):
    state = read_state()
    if not state:
        if verbose:
            print('当前没有已应用的替换。')
        return False
    if state['cn'] != str(cn):
        raise RuntimeError('替换记录属于另一个目录。')
    def check(e):
        p = safe(cn, e['path'])
        if not p.is_file() or digest(p) != e['patched']:
            return e['path']
    bad = [path for path in io_map(check, state['entries']) if path]
    if verbose:
        print(f"文件校验：{len(state['entries']) - len(bad)}/{len(state['entries'])} 一致。")
        for path in bad[:20]:
            print('已变化：' + path)
    return not bad


def apply(cn, jp):
    require_resources_ready(cn)
    # A mismatched JP update must not undo a working CN artwork replacement.
    cm, _, _ = manifest(cn)
    jm, _, _ = manifest(jp)
    for key in ('CLIENT_VER', 'GAME_VER'):
        if cm[key] != jm[key]:
            raise RuntimeError(f'两服 {key} 不一致（国服 {cm[key]} / 日服 {jm[key]}），保留现有替换；请先运行一键恢复，正常更新两服后再替换。')
    old = read_state()
    if old and old.get('complete') and old.get('recipe') == digest(Path(__file__)) and old['fingerprints'] == [manifest(cn)[2], manifest(jp)[2]] and verify(cn, False):
        print('当前版本已经替换，全部文件校验一致，无需重复写入。')
        return
    if old:
        restore(cn)
    print('替换前核对官方资源完整性并准备美术补丁……', flush=True)
    # Both stages only read game files. Finish both successfully before any
    # backup, switch-slot preparation, or client record/game-file write.
    with ThreadPoolExecutor(max_workers=1) as checking:
        audit = checking.submit(audit_official_bundles, cn, True)
        report = reusable_plan(cn, jp)
        _, checked_manifest, missing, _ = audit.result()
    if missing:
        raise RuntimeError('国服官方资源缺失或损坏，请先运行一键恢复安排资源补全：' + '、'.join(missing[:8]))
    if checked_manifest != report['fingerprints'][0]:
        raise RuntimeError('检查期间官方清单发生变化，请重试。')
    if not report['bundles']:
        print('本版本没有可安全替换的差异美术包。')
        return
    state = {'cn': str(cn), 'fingerprints': report['fingerprints'], 'versions': report['versions'], 'recipe': report['recipe'],
             'complete': False, 'entries': []}
    print('核对目标文件、备份与同盘切换缓存……', flush=True)
    candidates = []
    for name, p in report['bundles'].items():
        targets = {target for target in layers(cn, name) if target.is_file()}
        # Persistent is the writable game resource tier; also replace existing shadow copies.
        targets.add(cn / 'Persistent_Store/AssetBundles' / name)
        candidates.extend((Path(p['output']), target, p['sha256']) for target in sorted(targets))
    def inspect_target(candidate):
        source, target, patched = candidate
        previous = digest(target) if target.exists() else None
        if previous != patched:
            return source, target, previous, patched
    changes = [change for change in io_map(inspect_target, candidates) if change]
    def required_space(change):
        source, target, previous, patched = change
        needed = 0
        slot = switch_slot(cn, str(target.relative_to(cn)), 'patched')
        if not slot.is_file() or digest(slot) != patched:
            needed += source.stat().st_size
        if previous and not (ROOT / 'backups/objects' / previous).exists():
            needed += target.stat().st_size
        return needed
    needed = sum(io_map(required_space, changes))
    if shutil.disk_usage(cn).free < needed + 512 * 1024 * 1024:
        raise RuntimeError('磁盘空间不足以安全备份和替换。')
    ensure_closed()
    if report['fingerprints'] != [manifest(cn)[2], manifest(jp)[2]]:
        raise RuntimeError('准备过程中客户端已更新，请重试。')
    state['client_state'] = snapshot_client_state(cn)
    # Save all originals and the complete recovery journal before first game-file write.
    backups = {previous: target for _, target, previous, _ in changes if previous}
    def prepare_backup(item):
        previous, target = item
        backup = ROOT / 'backups/objects' / previous
        if not backup.exists():
            atomic_copy(target, backup)
        if digest(backup) != previous:
            raise RuntimeError('原文件备份校验失败：' + target.name)
    io_map(prepare_backup, backups.items())

    safe(cn, '.art-switch').mkdir(parents=True, exist_ok=True)
    def prepare_slot(change):
        source, target, previous, patched = change
        rel = str(target.relative_to(cn))
        slot = switch_slot(cn, rel, 'patched')
        if not slot.is_file() or digest(slot) != patched:
            atomic_copy(source, slot)
        return {'path': rel, 'original': previous, 'patched': patched, 'switch': True}
    state['entries'] = io_map(prepare_slot, changes)
    ensure_closed()
    if report['fingerprints'] != [manifest(cn)[2], manifest(jp)[2]]:
        raise RuntimeError('备份准备过程中客户端已更新，请重试。')
    save_json(STATE, state)
    try:
        for index, (source, target, previous, patched) in enumerate(changes, 1):
            if (digest(target) if target.exists() else None) != previous:
                raise RuntimeError('文件被其他程序改动：' + target.name)
            rel = str(target.relative_to(cn))
            if previous:
                verified_move(target, switch_slot(cn, rel, 'original'), previous)
            verified_move(switch_slot(cn, rel, 'patched'), target, patched)
            if index % 30 == 0:
                print(f'切换并校验 {index}/{len(changes)}', flush=True)
        if not verify(cn):
            raise RuntimeError('写入后的校验失败')
        state['complete'] = True
        save_hash_cache(recovery_root=cn)
        save_json(STATE, state)
    except BaseException:
        restore(cn)
        raise
    print(f"替换完成：{len(report['bundles'])} 个资源包（含必要加载索引），共 {len(changes)} 个文件位置。原文件已备份。", flush=True)
    print('文件与资源结构校验不等于游戏内显示验证；请进游戏检查角色立绘和Live2D。')


def main():
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['apply', 'restore', 'verify', 'plan', 'configure'], default='apply', nargs='?')
    parser.add_argument('--full', action='store_true', help='忽略跨次校验缓存，重新读取文件内容')
    args = parser.parse_args()
    (ROOT / '.work').mkdir(exist_ok=True)
    # Lock lifetime follows process lifetime, including crashes.
    import msvcrt
    with (ROOT / '.work/tool.lock').open('a+b') as lock:
        lock.seek(0)
        if not lock.read(1):
            lock.write(b'0'); lock.flush()
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            raise RuntimeError('替换工具正在运行，请勿重复启动。')
        if args.action == 'configure':
            configure_roots()
            return 0
        started = time.perf_counter()
        load_hash_cache(full=args.full, for_restore=args.action == 'restore')
        try:
            cn, jp = roots()
            if args.action != 'verify':
                ensure_closed()
            if args.action == 'apply':
                apply(cn, jp)
            elif args.action == 'restore':
                restore(cn, prepare_update=True)
                save_hash_cache(recovery_root=cn)
            elif args.action == 'verify':
                if not verify(cn):
                    return 2
            else:
                if read_state():
                    raise RuntimeError('请先恢复原文件再生成新的预览；已应用内容请使用校验入口。')
                build_plan(cn, jp)
        finally:
            save_hash_cache()
            print(f"用时 {time.perf_counter() - started:.2f} 秒；"
                  f"复用校验 {HASH_STATS['reused']} 个，读取 {HASH_STATS['bytes'] / 1024 ** 2:.1f} MiB。", flush=True)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print('\n未完成：' + str(exc), flush=True)
        (ROOT / 'reports').mkdir(exist_ok=True)
        (ROOT / 'reports/error.txt').write_text(traceback.format_exc(), encoding='utf-8')
        sys.exit(1)
