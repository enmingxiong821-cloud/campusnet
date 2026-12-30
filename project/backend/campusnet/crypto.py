"""密码编码与本地凭据封装。

Windows 优先使用当前用户 DPAPI；其他平台和 DPAPI 不可用时使用带完整性
校验的本机密钥封装。旧版 v1 token 继续可读，避免升级时丢失已有账号。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import sys
import threading
import time
from pathlib import Path

_PASSWORD_MODES = ("plain", "base64", "md5", "md5_base64", "sha256")


def encode_password(password: str, mode: str) -> str:
    if mode not in _PASSWORD_MODES:
        raise ValueError(f"未知的密码编码方式: {mode}")
    if mode == "plain":
        return password
    if mode == "base64":
        return base64.b64encode(password.encode("utf-8")).decode("ascii")
    if mode in ("md5", "md5_base64"):
        # 协议兼容：门户password模式要求 md5，不是本地存储哈希。
        digest = hashlib.md5(password.encode("utf-8"), usedforsecurity=False).hexdigest()
        if mode == "md5":
            return digest
        return base64.b64encode(digest.encode("ascii")).decode("ascii")
    return hashlib.sha256(password.encode("utf-8"), usedforsecurity=False).hexdigest()


def decode_password(value: str, mode: str) -> str:
    """把门户表单里的密码字段还原成明文，用于比对是否需要重连。"""
    if mode not in _PASSWORD_MODES:
        raise ValueError(f"未知的密码编码方式: {mode}")
    if mode == "plain":
        return value
    if mode == "base64":
        try:
            return base64.b64decode(value.encode("ascii")).decode("utf-8")
        except Exception:
            return ""
    if mode == "md5_base64":
        try:
            return base64.b64decode(value.encode("ascii")).decode("ascii")
        except Exception:
            return ""
    if mode == "md5":
        return value  # 摘要不可逆，仅供日志比对
    return value


def obfuscate(password: str) -> str:
    """封装密码，优先使用 Windows 当前用户 DPAPI。"""
    if os.name == "nt":
        token = _dpapi_protect(password.encode("utf-8"))
        if token:
            return f"v3.dpapi.{base64.urlsafe_b64encode(token).decode('ascii')}"

    key = _local_key()
    raw = password.encode("utf-8")
    nonce = secrets.token_bytes(16)
    stream = _keystream(key + nonce, len(raw))
    mixed = bytes(b ^ k for b, k in zip(raw, stream))
    payload = nonce + mixed
    mac = hmac.new(key, payload, hashlib.sha256).digest()
    return (
        "v2."
        f"{base64.urlsafe_b64encode(payload).decode('ascii')}."
        f"{base64.urlsafe_b64encode(mac).decode('ascii')}"
    )


def deobfuscate(token: str) -> str:
    if token.startswith("v3.dpapi."):
        try:
            raw = base64.urlsafe_b64decode(token.split(".", 2)[2].encode("ascii"))
        except Exception:
            return ""
        plain = _dpapi_unprotect(raw) if os.name == "nt" else None
        return plain.decode("utf-8", errors="replace") if plain is not None else ""

    if token.startswith("v2."):
        try:
            _, payload_b64, mac_b64 = token.split(".", 2)
            payload = base64.urlsafe_b64decode(payload_b64.encode("ascii"))
            expected = base64.urlsafe_b64decode(mac_b64.encode("ascii"))
            if len(payload) < 16:
                return ""
            key = _local_key()
            actual = hmac.new(key, payload, hashlib.sha256).digest()
            if not hmac.compare_digest(actual, expected):
                return ""
            nonce, mixed = payload[:16], payload[16:]
            raw = bytes(b ^ k for b, k in zip(mixed, _keystream(key + nonce, len(mixed))))
            return raw.decode("utf-8", errors="replace")
        except Exception:
            return ""

    # v1 compatibility: the old token carried its stream key in the value.
    try:
        version, key_b64, blob = token.split(".", 2)
        if version != "v1":
            return ""
        key = base64.urlsafe_b64decode(key_b64.encode("ascii"))
        raw = base64.urlsafe_b64decode(blob.encode("ascii"))
    except Exception:
        return ""
    stream = _keystream(key, len(raw))
    return bytes(b ^ k for b, k in zip(raw, stream)).decode("utf-8", errors="replace")


def _dpapi_protect(raw: bytes) -> bytes | None:
    if os.name != "nt":
        return None
    try:
        import ctypes

        class Blob(ctypes.Structure):
            _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        source = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
        inp = Blob(len(raw), source)
        out = Blob()
        flags = 0x01  # CRYPTPROTECT_UI_FORBIDDEN
        if not crypt32.CryptProtectData(ctypes.byref(inp), None, None, None, None, flags, ctypes.byref(out)):
            return None
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            kernel32.LocalFree(out.pbData)
    except Exception:
        return None


def _dpapi_unprotect(raw: bytes) -> bytes | None:
    if os.name != "nt":
        return None
    try:
        import ctypes

        class Blob(ctypes.Structure):
            _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        source = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
        inp = Blob(len(raw), source)
        out = Blob()
        flags = 0x01
        if not crypt32.CryptUnprotectData(ctypes.byref(inp), None, None, None, None, flags, ctypes.byref(out)):
            return None
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            kernel32.LocalFree(out.pbData)
    except Exception:
        return None


class KeyPermissionError(RuntimeError):
    """POSIX 上密钥文件权限无法收紧：拒绝继续，不能按「损坏」改名换新密钥。"""


class KeyReadError(KeyPermissionError):
    """密钥文件读不出（权限 / IO 错误）：同样拒绝改名换新密钥，不能把好密钥晾到一边。"""


def key_file_path() -> Path:
    """本机密钥文件的生效路径：CAMPUSNET_KEY_FILE（strip 后非空）否则默认路径。

    审查 storage-config-10：crypto 与 doctor 共用这一份解析，避免 doctor 在空白
    环境变量下检查名为空格的文件、crypto 却用 ~/.campusnet_obf.key 的口径漂移。
    """
    raw_path = os.environ.get("CAMPUSNET_KEY_FILE", "").strip()
    return Path(raw_path).expanduser() if raw_path else Path(_key_file_path())


def _restrict_key_permissions(key_file: Path) -> None:
    """POSIX 上把已有密钥文件收紧到 0600（与 auth 令牌同一口径，security-core-7）。

    审查 storage-config-9：只收紧、不放大。用户特意把密钥设成只读（无写位，
    如 0400/0444）时，以前无条件 chmod 0600 会把写位补回去、只读保护失效；
    与 storage._restrict_permissions 同口径：有写位时收紧到 0600，无写位时
    只摘掉组/其他权限位（0444 → 0400），保持只读。
    """
    if os.name != "posix":
        return
    try:
        mode = os.stat(key_file).st_mode & 0o777
        key_file.chmod(0o600 if mode & 0o222 else mode & ~0o077)
    except OSError as exc:
        raise KeyPermissionError(
            f"密钥文件 {key_file} 权限无法收紧到 0600：{type(exc).__name__}: {exc}。"
            "该文件可解开库里所有账号密码与门户会话 Cookie，"
            "请确认它归当前运行用户所有并手动设为 0600 后重试。"
        ) from exc


def _read_key_file(key_file: Path) -> bytes:
    """读取已有密钥；内容损坏时抛 RuntimeError，读文件 OSError 抛 KeyReadError。

    审查 storage-config-2：读文件本身失败（PermissionError/EIO/EMFILE 等）属于
    权限/IO 故障，不是「文件损坏」，必须转成 KeyReadError 让 _local_key 直接向上抛，
    绝不能走改名备份 + 换新密钥的分支——那会让全部 v2 密文静默解不开。
    """
    try:
        text = key_file.read_text(encoding="utf-8")
    except OSError as exc:
        raise KeyReadError(
            f"密钥文件 {key_file} 读不出（{type(exc).__name__}: {exc}）。"
            "该文件可解开库里所有账号密码与门户会话 Cookie；"
            "这是权限或 IO 故障，不会改名换新密钥，请修复后重试。"
        ) from exc
    except UnicodeDecodeError as exc:
        # 内容不是合法 UTF-8：属于文件损坏，仍按损坏处理（改名备份 + 新密钥）。
        raise RuntimeError(
            f"密钥文件 {key_file} 读不出或已损坏。"
            "请先备份它，确认内容后删除再重试（删掉会生成新密钥，旧密文将无法解密）。"
        ) from exc
    try:
        raw = base64.urlsafe_b64decode(text.strip().encode("ascii"))
    except Exception as exc:  # noqa: BLE001 - 内容损坏统一转成可读的说明
        raise RuntimeError(
            f"密钥文件 {key_file} 读不出或已损坏。"
            "请先备份它，确认内容后删除再重试（删掉会生成新密钥，旧密文将无法解密）。"
        ) from exc
    if len(raw) != 32:
        raise RuntimeError(
            f"密钥文件 {key_file} 长度不对（{len(raw)} 字节，应为 32）。"
            "请先备份再处理。"
        )
    # 旧版本或外部改松权限留在磁盘上的密钥文件（常见 0644）在这里收紧。
    _restrict_key_permissions(key_file)
    return raw


_TEMP_KEY: bytes | None = None
_TEMP_KEY_LOCK = threading.Lock()


def _temp_key(key: bytes) -> bytes:
    """密钥文件写不下去时的进程内兜底：第一次生成的密钥缓存住。

    每次调用都重新随机的话，同进程里 obfuscate 出来的 v2 密文马上就解不开
    （审查 P2）。"""
    global _TEMP_KEY
    with _TEMP_KEY_LOCK:
        if _TEMP_KEY is None:
            _TEMP_KEY = key
        return _TEMP_KEY


def _local_key() -> bytes:
    """密钥优先来自环境变量；否则在用户目录放一个 .key 文件。

    已有文件能读就用；读不出（损坏/长度不对）时把它改名成 .corrupt-<时间>.bak
    备份后另生成新密钥，程序照常可用，旧密文还能拿备份密钥恢复。
    新密钥先写完整到同目录临时文件再原子落位（os.link，目标已存在则读它），
    别的进程不会看到 0 字节的半成品而误判损坏（审查 P2）。
    """
    env = os.environ.get("CAMPUSNET_OBF_KEY")
    if env:
        return hashlib.sha256(env.encode("utf-8")).digest()
    # 审查 storage-config-8：与 paths.db_path 同一写法——strip 后空串回退默认路径。
    # 以前不 strip：空串被当成 Path('.')（当前目录），_local_key 在 with_name 处
    # 抛未捕获 ValueError；空白串则在 cwd 建一个带空格的密钥文件，换目录即换密钥。
    # 审查 storage-config-10：路径解析抽到 key_file_path()，doctor 共用同一份。
    key_file = key_file_path()
    if key_file.exists():
        if not key_file.is_file():
            # 审查 storage-config-2：CAMPUSNET_KEY_FILE 指到目录（或其它非普通文件）
            # 时不能走「损坏密钥 → 改名备份」分支——那会把整个目录改名成
            # .corrupt-*.bak。非普通文件直接报错，不动它。
            raise RuntimeError(
                f"密钥路径 {key_file} 不是普通文件（可能是目录）。"
                "请把 CAMPUSNET_KEY_FILE 指向具体的密钥文件，或删除该设置后重试。"
            )
        try:
            return _read_key_file(key_file)
        except KeyPermissionError:
            # 权限收紧失败不是「文件损坏」：不能改名备份再换新密钥把旧密钥晾到一边，
            # 与 auth 令牌权限收紧失败拒绝启动同一口径。
            raise
        except RuntimeError as exc:
            # 损坏的旧密钥不覆盖，改名备份后生成新密钥：程序照常能用，
            # 旧密文也还有用备份密钥恢复的机会。
            backup = key_file.with_name(f"{key_file.name}.corrupt-{int(time.time())}.bak")
            try:
                key_file.replace(backup)
            except OSError:
                raise exc from None
            print(
                f"[警告] {exc} 已把损坏的密钥文件 {key_file} 备份为 {backup}，"
                "并生成新密钥；此前保存的 v2 密文需要把备份文件放回原位才能解开。",
                file=sys.stderr,
            )
    key = secrets.token_bytes(32)
    encoded = base64.urlsafe_b64encode(key)
    tmp = key_file.with_name(f".{key_file.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        key_file.parent.mkdir(parents=True, exist_ok=True)
        # 以 0600 建好再写：write_text 是按 umask 落盘的（POSIX 通常 0644），
        # 「写完再 chmod」中间那段窗口里，同机其他用户就能读到这把钥匙。
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError:
        # 目录不可写：本次会话用缓存的临时密钥，至少还能跑。
        return _temp_key(key)
    try:
        try:
            written = os.write(fd, encoded)
        except OSError:
            written = -1
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    try:
        if written != len(encoded):
            return _temp_key(key)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        try:
            os.link(tmp, key_file)
        except FileExistsError:
            # 另一个进程先落位了：读它的
            return _read_key_file(key_file)
        except OSError:
            # 少数文件系统不支持硬链接：退回 O_EXCL 直写
            try:
                fd2 = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                return _read_key_file(key_file)
            except OSError:
                return _temp_key(key)
            try:
                if os.write(fd2, encoded) != len(encoded):
                    return _temp_key(key)
            except OSError:
                return _temp_key(key)
            finally:
                try:
                    os.close(fd2)
                except OSError:
                    pass
        return key
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def _key_file_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".campusnet_obf.key")


def _keystream(key: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hmac.new(key, counter.to_bytes(4, "big"), hashlib.sha256).digest())
        counter += 1
    return bytes(out[:length])


class CredentialExportError(Exception):
    """可移植凭据封套的加解密失败：口令不对、文件被改动或格式不受支持。"""


EXPORT_KDF = "pbkdf2-sha256"
EXPORT_VERSION = 1
EXPORT_ITERATIONS = 200_000
EXPORT_SALT_BYTES = 16
EXPORT_NONCE_BYTES = 16


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _unb64(text: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(text.encode("ascii"))
    except Exception as exc:  # noqa: BLE001 - 编码坏掉一律当成文件损坏
        raise CredentialExportError("导出文件里的编码非法") from exc


def encrypt_blob(
    plaintext: bytes,
    passphrase: str,
    *,
    iterations: int = EXPORT_ITERATIONS,
    salt: bytes | None = None,
    nonce: bytes | None = None,
) -> dict[str, object]:
    """用导出口令加密一段数据，返回可直接 json.dumps 的封套。

    与本机封装的区别：本机封装绑机器/用户（Windows 走 DPAPI，其它平台走
    ~/.campusnet_obf.key），所以备份数据库无法跨机恢复；这份封套只绑口令，
    换机、重装系统后仍能解——代价是必须选一个足够强的口令。
    """
    if not passphrase:
        raise CredentialExportError("导出口令不能为空")
    salt = salt or secrets.token_bytes(EXPORT_SALT_BYTES)
    nonce = nonce or secrets.token_bytes(EXPORT_NONCE_BYTES)
    key = hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, int(iterations)
    )
    mixed = bytes(
        byte ^ item
        for byte, item in zip(plaintext, _keystream(key + nonce, len(plaintext)))
    )
    body = nonce + mixed
    mac = hmac.new(key, salt + body, hashlib.sha256).digest()
    return {
        "version": EXPORT_VERSION,
        "kdf": EXPORT_KDF,
        "iterations": int(iterations),
        "salt": _b64(salt),
        "body": _b64(body),
        "mac": _b64(mac),
    }


def decrypt_blob(envelope: object, passphrase: str) -> bytes:
    if not isinstance(envelope, dict):
        raise CredentialExportError("导出文件结构不对")
    if envelope.get("version") != EXPORT_VERSION or envelope.get("kdf") != EXPORT_KDF:
        raise CredentialExportError("导出文件版本或算法不受支持")
    if not passphrase:
        raise CredentialExportError("导入口令不能为空")
    try:
        raw_iterations = envelope["iterations"]
    except KeyError as exc:
        raise CredentialExportError("导出文件缺少 KDF 参数") from exc
    # 审查 storage-config-5：iterations 只收真正的整数。bool 是 int 子类要显式拒掉；
    # JSON 里的 Infinity 会被 json.loads 解析成 float('inf')，旧实现 int(inf) 抛裸
    # OverflowError，破坏了 CredentialExportError 契约（也不收 float 形态的数值）。
    if isinstance(raw_iterations, bool) or not isinstance(raw_iterations, int):
        raise CredentialExportError("导出文件的 KDF 迭代次数参数格式不对（应为整数）")
    iterations = raw_iterations
    # 迭代次数来自外部文件：设成 2**31 能把单线程挂死，0/负数会让 pbkdf2 抛裸异常。
    if not (1000 <= iterations <= 10_000_000):
        raise CredentialExportError(
            f"导出文件的 KDF 迭代次数不合理：{iterations}（应在 1000–10000000 之间）"
        )
    salt = _unb64(str(envelope.get("salt", "")))
    body = _unb64(str(envelope.get("body", "")))
    expected = _unb64(str(envelope.get("mac", "")))
    if len(body) <= EXPORT_NONCE_BYTES:
        raise CredentialExportError("导出文件内容不完整")
    try:
        key = hashlib.pbkdf2_hmac(
            "sha256", passphrase.encode("utf-8"), salt, iterations
        )
    except ValueError as exc:
        raise CredentialExportError("导出文件的 KDF 参数无法使用") from exc
    actual = hmac.new(key, salt + body, hashlib.sha256).digest()
    if not hmac.compare_digest(actual, expected):
        # 口令错与文件被改在密码学上不可区分，如实说明两种可能。
        raise CredentialExportError("口令不对，或导出文件已被改动")
    nonce, mixed = body[:EXPORT_NONCE_BYTES], body[EXPORT_NONCE_BYTES:]
    return bytes(
        byte ^ item for byte, item in zip(mixed, _keystream(key + nonce, len(mixed)))
    )
