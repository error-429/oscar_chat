import socket
import struct
import threading
import hashlib
import time
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, simpledialog
from dataclasses import dataclass, field
from typing import Optional, Callable, Dict, List
import queue
import re


# ─────────────────────────────────────────────
#  OSCAR Protocol Constants
# ─────────────────────────────────────────────

# FLAP Channels
FLAP_CHANNEL_NEWCONN  = 0x01
FLAP_CHANNEL_SNAC     = 0x02
FLAP_CHANNEL_FLAPERR  = 0x03
FLAP_CHANNEL_CLOSCONN = 0x04
FLAP_CHANNEL_KEEPALIVE= 0x05

# SNAC Families
FAMILY_GENERIC    = 0x0001
FAMILY_LOCATION   = 0x0002
FAMILY_BUDDY      = 0x0003
FAMILY_ICBM       = 0x0004
FAMILY_ADVERTISEMENT = 0x0005
FAMILY_INVITE     = 0x0006
FAMILY_ADMIN      = 0x0007
FAMILY_POPUP      = 0x0008
FAMILY_BOS        = 0x0009
FAMILY_LOOKUP     = 0x000A
FAMILY_STATS      = 0x000B
FAMILY_TRANSLATE  = 0x000C
FAMILY_CHAT_NAV   = 0x000D
FAMILY_CHAT       = 0x000E
FAMILY_ODIR       = 0x000F
FAMILY_SSI        = 0x0013
FAMILY_AUTH       = 0x0017
FAMILY_EMAIL      = 0x0018

# Generic SNACs
SNAC_GENERIC_ERROR          = 0x0001
SNAC_GENERIC_CLIENT_READY   = 0x0002
SNAC_GENERIC_SERVER_READY   = 0x0003
SNAC_GENERIC_NEW_SERVICE    = 0x0004
SNAC_GENERIC_REDIRECT       = 0x0005
SNAC_GENERIC_RATE_PARAMS_REQ= 0x0006
SNAC_GENERIC_RATE_PARAMS    = 0x0007
SNAC_GENERIC_RATE_ADD       = 0x0008
SNAC_GENERIC_RATE_WARN      = 0x0009
SNAC_GENERIC_RATE_LIMIT     = 0x000A
SNAC_GENERIC_USER_INFO_REQ  = 0x000B
SNAC_GENERIC_USER_INFO      = 0x000F
SNAC_GENERIC_EVIL_NOTIF     = 0x0010
SNAC_GENERIC_IDLE_NOTIF     = 0x0011
SNAC_GENERIC_MIGRATE        = 0x0012
SNAC_GENERIC_MOTD           = 0x0013
SNAC_GENERIC_PRIV_FLAGS     = 0x0014
SNAC_GENERIC_WELLKNOWN      = 0x0015
SNAC_GENERIC_NOOP           = 0x0016
SNAC_GENERIC_CAPABILITIES   = 0x0017
SNAC_GENERIC_PING           = 0x001D

# Auth SNACs
SNAC_AUTH_MD5_KEY_REQ  = 0x0006
SNAC_AUTH_MD5_KEY_RESP = 0x0007
SNAC_AUTH_LOGIN_REQ    = 0x0002
SNAC_AUTH_LOGIN_RESP   = 0x0003
SNAC_AUTH_LOGOFF       = 0x0001
SNAC_AUTH_NEW_CONN     = 0x000B  # server sends this for new connection cookie

# Buddy List SNACs
SNAC_BUDDY_ADD         = 0x0004
SNAC_BUDDY_DEL         = 0x0005
SNAC_BUDDY_ONLINE      = 0x000B
SNAC_BUDDY_OFFLINE     = 0x000C
SNAC_BUDDY_RIGHTS_REQ  = 0x0002
SNAC_BUDDY_RIGHTS_RESP = 0x0003

# ICBM SNACs
SNAC_ICBM_ERROR           = 0x0001
SNAC_ICBM_PARAM_REQ       = 0x0004
SNAC_ICBM_PARAM_RESP      = 0x0005
SNAC_ICBM_SET_PARAMS      = 0x0002
SNAC_ICBM_SEND_MSG        = 0x0006
SNAC_ICBM_RECV_MSG        = 0x0007
SNAC_ICBM_MINI_TYPED_NOTIF= 0x0014

# Location SNACs
SNAC_LOCATION_RIGHTS_REQ  = 0x0002
SNAC_LOCATION_RIGHTS_RESP = 0x0003
SNAC_LOCATION_SET_INFO    = 0x0004
SNAC_LOCATION_GET_INFO    = 0x0005
SNAC_LOCATION_USER_INFO   = 0x0006

# TLV Types
TLV_SCREEN_NAME   = 0x0001
TLV_PASSWORD_MD5  = 0x0025
TLV_PASSWORD_ROAST= 0x0002
TLV_CLIENT_NAME   = 0x0003
TLV_CLIENT_VER    = 0x0004
TLV_RECONNECT_HOST= 0x0005
TLV_COOKIE        = 0x0006
TLV_ERROR_CODE    = 0x0008
TLV_DISCONNECT_REASON = 0x0009
TLV_RECONNECT_HERE= 0x000B
TLV_AUTH_KEY      = 0x0007
TLV_ONLINE_TIME   = 0x000F
TLV_MEMBER_SINCE  = 0x0010
TLV_SIG_TYPE      = 0x001D
TLV_SIG_DATA      = 0x001E
TLV_CLIENT_COUNTRY= 0x000E
TLV_CLIENT_LANG   = 0x000F
TLV_USER_STATUS   = 0x0006
TLV_DC_INFO       = 0x000C
TLV_USER_CLASS    = 0x0001
TLV_CAPABILITY    = 0x0004

# User status flags
STATUS_ONLINE  = 0x0000
STATUS_AWAY    = 0x0001
STATUS_DND     = 0x0002
STATUS_NA      = 0x0004
STATUS_OCCUPIED= 0x0010
STATUS_FREE_FOR_CHAT = 0x0020
STATUS_INVISIBLE = 0x0100

AIM_MD5_STRING = "AOL Instant Messenger (SM)"

# ICQ "roasting" key
ICQ_ROAST_KEY = bytes([
    0xF3, 0x26, 0x81, 0xC4, 0x39, 0x86, 0xDB, 0x92,
    0x71, 0xA3, 0xB9, 0xE6, 0x53, 0x7A, 0x95, 0x7C
])


# ─────────────────────────────────────────────
#  Low-level protocol helpers
# ─────────────────────────────────────────────

def roast_password(password: str) -> bytes:
    """ICQ password 'roasting' (XOR obfuscation)."""
    pw = password.encode('latin-1')
    result = bytearray(len(pw))
    for i, b in enumerate(pw):
        result[i] = b ^ ICQ_ROAST_KEY[i % len(ICQ_ROAST_KEY)]
    return bytes(result)


def make_tlv(tag: int, data: bytes) -> bytes:
    return struct.pack('>HH', tag, len(data)) + data


def make_tlv_str(tag: int, s: str) -> bytes:
    return make_tlv(tag, s.encode('utf-8'))


def make_tlv_u16(tag: int, val: int) -> bytes:
    return make_tlv(tag, struct.pack('>H', val))


def make_tlv_u32(tag: int, val: int) -> bytes:
    return make_tlv(tag, struct.pack('>I', val))


def parse_tlvs(data: bytes) -> Dict[int, bytes]:
    """Parse TLV list from bytes, return dict tag→value."""
    result = {}
    offset = 0
    while offset + 4 <= len(data):
        tag, length = struct.unpack_from('>HH', data, offset)
        offset += 4
        if offset + length > len(data):
            break
        result[tag] = data[offset:offset + length]
        offset += length
    return result


@dataclass
class FlapHeader:
    channel: int
    seq: int
    length: int


@dataclass
class Snac:
    family: int
    subtype: int
    flags: int
    request_id: int
    data: bytes = b''


def pack_flap(channel: int, seq: int, payload: bytes) -> bytes:
    return struct.pack('>BBHH', 0x2A, channel, seq, len(payload)) + payload


def pack_snac(family: int, subtype: int, flags: int, request_id: int, data: bytes = b'') -> bytes:
    return struct.pack('>HHHI', family, subtype, flags, request_id) + data


# ─────────────────────────────────────────────
#  OSCAR Connection
# ─────────────────────────────────────────────

class OscarConnection:
    """Low-level OSCAR connection handling FLAP framing."""

    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.sock: Optional[socket.socket] = None
        self._seq = 0
        self._lock = threading.Lock()
        self._recv_buf = b''

    def connect(self, timeout=10):
        self.sock = socket.create_connection((self.host, self.port), timeout=timeout)
        self.sock.settimeout(None)

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None

    def _next_seq(self) -> int:
        with self._lock:
            self._seq = (self._seq + 1) & 0xFFFF
            return self._seq

    def send_flap(self, channel: int, payload: bytes):
        frame = pack_flap(channel, self._next_seq(), payload)
        with self._lock:
            self.sock.sendall(frame)

    def send_snac(self, family: int, subtype: int, data: bytes = b'', flags=0, req_id=None):
        if req_id is None:
            req_id = self._next_seq()
        snac = pack_snac(family, subtype, flags, req_id, data)
        self.send_flap(FLAP_CHANNEL_SNAC, snac)

    def recv_flap(self) -> tuple:
        """Receive one FLAP frame. Returns (channel, payload)."""
        # Read header (6 bytes: *, channel, seq(2), len(2))
        header = self._recv_exactly(6)
        if not header:
            return None, None
        if header[0] != 0x2A:
            raise ValueError(f"Bad FLAP start byte: 0x{header[0]:02X}")
        channel = header[1]
        # seq = struct.unpack_from('>H', header, 2)[0]
        length = struct.unpack_from('>H', header, 4)[0]
        payload = self._recv_exactly(length) if length else b''
        return channel, payload

    def _recv_exactly(self, n: int) -> bytes:
        data = b''
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:
                raise ConnectionError("Connection closed by server")
            data += chunk
        return data


# ─────────────────────────────────────────────
#  OSCAR Client
# ─────────────────────────────────────────────

class OscarClient:
    """
    Full OSCAR client implementing:
      - Authentication (MD5 and roasted password)
      - Buddy list management
      - IM sending/receiving
      - Status updates
    """

    def __init__(self, server: str, port: int, screen_name: str, password: str,
                 on_message: Callable = None,
                 on_buddy_update: Callable = None,
                 on_status: Callable = None,
                 on_error: Callable = None,
                 use_icq: bool = False):
        self.auth_server = server
        self.auth_port = port
        self.screen_name = screen_name
        self.password = password
        self.on_message = on_message
        self.on_buddy_update = on_buddy_update
        self.on_status = on_status
        self.on_error = on_error
        self.use_icq = use_icq

        self._conn: Optional[OscarConnection] = None
        self._bos_conn: Optional[OscarConnection] = None
        self._running = False
        self._req_id = 1
        self._buddies: Dict[str, dict] = {}
        self._thread: Optional[threading.Thread] = None

    def _next_req(self) -> int:
        self._req_id += 1
        return self._req_id

    # ── Authentication phase ──────────────────

    def connect(self):
        self._report_status("Подключение к серверу авторизации...")
        conn = OscarConnection(self.auth_server, self.auth_port)
        conn.connect()
        self._conn = conn

        # Step 1: receive FLAP hello (channel 1)
        channel, payload = conn.recv_flap()
        if channel != FLAP_CHANNEL_NEWCONN:
            raise ConnectionError(f"Ожидался FLAP ch=1, получен ch={channel}")

        # Step 2: send client hello
        conn.send_flap(FLAP_CHANNEL_NEWCONN, struct.pack('>I', 1))

        # Step 3: request MD5 auth key
        sn_bytes = self.screen_name.encode('utf-8')
        data = make_tlv(TLV_SCREEN_NAME, sn_bytes)
        conn.send_snac(FAMILY_AUTH, SNAC_AUTH_MD5_KEY_REQ, data, req_id=self._next_req())

        # Step 4: receive auth key
        channel, payload = conn.recv_flap()
        if channel != FLAP_CHANNEL_SNAC:
            raise ConnectionError("Ожидался SNAC для auth key")
        snac = self._parse_snac(payload)
        if snac.family == FAMILY_AUTH and snac.subtype == SNAC_AUTH_MD5_KEY_RESP:
            tlvs = parse_tlvs(snac.data)
            auth_key = tlvs.get(TLV_AUTH_KEY, b'')
        else:
            raise ConnectionError(f"Unexpected SNAC {snac.family:04X}/{snac.subtype:04X} during auth key")

        # Step 5: compute MD5 hash and send login
        self._report_status("Авторизация...")
        md5 = hashlib.md5()
        md5.update(auth_key)
        md5.update(self.password.encode('utf-8'))
        md5.update(AIM_MD5_STRING.encode('utf-8'))
        pw_hash = md5.digest()

        login_data = (
            make_tlv(TLV_SCREEN_NAME, sn_bytes) +
            make_tlv(TLV_PASSWORD_MD5, pw_hash) +
            make_tlv_str(0x0003, "OscarPyClient") +
            make_tlv_u16(0x0016, 0x0109) +
            make_tlv_u16(0x0017, 0x0000) +
            make_tlv_u16(0x0018, 0x0000) +
            make_tlv_u16(0x0019, 0x0000) +
            make_tlv_u16(0x001A, 0x0000) +
            make_tlv_str(0x000E, "ru") +
            make_tlv_str(0x000F, "ru")
        )
        conn.send_snac(FAMILY_AUTH, SNAC_AUTH_LOGIN_REQ, login_data, req_id=self._next_req())

        # Step 6: receive login response (BOS server + cookie)
        bos_host, bos_port, cookie = self._recv_login_response(conn)
        conn.close()

        # Step 7: connect to BOS
        self._report_status(f"Подключение к BOS серверу {bos_host}:{bos_port}...")
        self._connect_bos(bos_host, bos_port, cookie)

    def _recv_login_response(self, conn: OscarConnection):
        """Wait for auth SNAC 0017/0003 with BOS info."""
        while True:
            channel, payload = conn.recv_flap()
            if channel == FLAP_CHANNEL_CLOSCONN:
                raise ConnectionError("Сервер закрыл соединение во время авторизации")
            if channel != FLAP_CHANNEL_SNAC:
                continue
            snac = self._parse_snac(payload)
            if snac.family == FAMILY_AUTH and snac.subtype == SNAC_AUTH_LOGIN_RESP:
                tlvs = parse_tlvs(snac.data)
                if TLV_ERROR_CODE in tlvs:
                    code = struct.unpack('>H', tlvs[TLV_ERROR_CODE])[0]
                    errors = {
                        0x0001: "Неверный никнейм или пароль",
                        0x0005: "Неверный пароль",
                        0x0018: "Превышен лимит попыток входа",
                        0x001C: "Клиент слишком старый",
                    }
                    raise ConnectionError(f"Ошибка входа: {errors.get(code, f'код {code}')}")
                bos_raw = tlvs.get(TLV_RECONNECT_HOST, b'').decode('latin-1')
                cookie  = tlvs.get(TLV_COOKIE, b'')
                if ':' in bos_raw:
                    bos_host, bos_port_s = bos_raw.rsplit(':', 1)
                    bos_port = int(bos_port_s)
                else:
                    bos_host = bos_raw
                    bos_port = self.auth_port
                return bos_host, bos_port, cookie

    def _connect_bos(self, host: str, port: int, cookie: bytes):
        conn = OscarConnection(host, port)
        conn.connect()
        self._bos_conn = conn

        # Hello
        channel, _ = conn.recv_flap()

        # Send cookie
        conn.send_flap(FLAP_CHANNEL_NEWCONN,
                       struct.pack('>I', 1) + make_tlv(TLV_COOKIE, cookie))

        # Main receive loop
        self._running = True
        self._thread = threading.Thread(target=self._bos_loop, daemon=True)
        self._thread.start()

    # ── BOS receive loop ──────────────────────

    def _bos_loop(self):
        conn = self._bos_conn
        try:
            while self._running:
                channel, payload = conn.recv_flap()
                if channel is None:
                    break
                if channel == FLAP_CHANNEL_SNAC:
                    self._handle_snac(self._parse_snac(payload))
                elif channel == FLAP_CHANNEL_CLOSCONN:
                    self._report_status("Сервер закрыл соединение")
                    break
                elif channel == FLAP_CHANNEL_KEEPALIVE:
                    conn.send_flap(FLAP_CHANNEL_KEEPALIVE, b'')
        except Exception as e:
            if self._running:
                self._report_error(f"Ошибка соединения: {e}")
        finally:
            self._running = False
            self._report_status("Отключено")

    def _parse_snac(self, data: bytes) -> Snac:
        if len(data) < 10:
            return Snac(0, 0, 0, 0, data)
        family, subtype, flags, req_id = struct.unpack_from('>HHHI', data)
        return Snac(family, subtype, flags, req_id, data[10:])

    def _handle_snac(self, snac: Snac):
        fam, sub = snac.family, snac.subtype

        # Generic
        if fam == FAMILY_GENERIC:
            if sub == SNAC_GENERIC_SERVER_READY:
                self._on_server_ready(snac)
            elif sub == SNAC_GENERIC_RATE_PARAMS:
                self._on_rate_params(snac)
            elif sub == SNAC_GENERIC_MOTD:
                self._report_status("Получено MOTD — соединение активно")

        # Auth / disconnects
        elif fam == FAMILY_AUTH:
            if sub == 0x0001:  # forced disconnect
                tlvs = parse_tlvs(snac.data)
                reason = tlvs.get(TLV_DISCONNECT_REASON, b'')
                self._report_error(f"Сервер отключил: {reason.decode('utf-8', errors='replace')}")

        # Buddy
        elif fam == FAMILY_BUDDY:
            if sub == SNAC_BUDDY_ONLINE:
                self._on_buddy_online(snac)
            elif sub == SNAC_BUDDY_OFFLINE:
                self._on_buddy_offline(snac)

        # ICBM (messages)
        elif fam == FAMILY_ICBM:
            if sub == SNAC_ICBM_RECV_MSG:
                self._on_recv_msg(snac)
            elif sub == SNAC_ICBM_PARAM_RESP:
                self._on_icbm_params(snac)

    def _on_server_ready(self, snac: Snac):
        """Server sent SNAC 0001/0003: request rates, set up services."""
        conn = self._bos_conn
        # Request rate parameters
        conn.send_snac(FAMILY_GENERIC, SNAC_GENERIC_RATE_PARAMS_REQ, req_id=self._next_req())

    def _on_rate_params(self, snac: Snac):
        """Acknowledge rate params, then bootstrap."""
        conn = self._bos_conn
        # ACK all rate classes
        data = snac.data
        if len(data) >= 2:
            num_classes = struct.unpack_from('>H', data)[0]
            ack_data = b''
            offset = 2
            for _ in range(num_classes):
                if offset + 2 <= len(data):
                    class_id = struct.unpack_from('>H', data, offset)[0]
                    ack_data += struct.pack('>H', class_id)
                    offset += 35  # skip rest of rate class record
            conn.send_snac(FAMILY_GENERIC, SNAC_GENERIC_RATE_ADD, ack_data, req_id=self._next_req())

        # Request buddy rights
        conn.send_snac(FAMILY_BUDDY, SNAC_BUDDY_RIGHTS_REQ, req_id=self._next_req())
        # Request location rights
        conn.send_snac(FAMILY_LOCATION, SNAC_LOCATION_RIGHTS_REQ, req_id=self._next_req())
        # Request ICBM params
        conn.send_snac(FAMILY_ICBM, SNAC_ICBM_PARAM_REQ, req_id=self._next_req())

    def _on_icbm_params(self, snac: Snac):
        """Set ICBM parameters and finalize login."""
        conn = self._bos_conn
        # Set ICBM params: channel 1, flags=3 (ack+offline), max msg len=8000
        params = struct.pack('>HIHHIIII',
            0x0000,   # channel
            0x00000003,  # flags
            0x1F40,   # max message snac size
            0x03E7,   # max sender warning
            0x03E7,   # max receiver warning
            0x0000,   # min message interval
            0x0000,   # unknown
            0x0000)   # unknown
        conn.send_snac(FAMILY_ICBM, SNAC_ICBM_SET_PARAMS, params, req_id=self._next_req())

        # Client ready
        ready = (
            struct.pack('>HH', FAMILY_GENERIC,  0x0003) + struct.pack('>HH', 0x0110, 0x0F5F) +
            struct.pack('>HH', FAMILY_LOCATION, 0x0001) + struct.pack('>HH', 0x0110, 0x0F5F) +
            struct.pack('>HH', FAMILY_BUDDY,    0x0001) + struct.pack('>HH', 0x0110, 0x0F5F) +
            struct.pack('>HH', FAMILY_ICBM,     0x0001) + struct.pack('>HH', 0x0110, 0x0F5F) +
            struct.pack('>HH', FAMILY_BOS,      0x0001) + struct.pack('>HH', 0x0110, 0x0F5F) +
            struct.pack('>HH', FAMILY_LOOKUP,   0x0001) + struct.pack('>HH', 0x0100, 0x0F5F) +
            struct.pack('>HH', FAMILY_STATS,    0x0001) + struct.pack('>HH', 0x0110, 0x0F5F)
        )
        conn.send_snac(FAMILY_GENERIC, SNAC_GENERIC_CLIENT_READY, ready, req_id=self._next_req())
        self._report_status(f"✓ Подключен как {self.screen_name}")

    def _on_buddy_online(self, snac: Snac):
        data = snac.data
        if not data:
            return
        sn_len = data[0]
        sn = data[1:1 + sn_len].decode('utf-8', errors='replace')
        warning = 0
        if len(data) >= 1 + sn_len + 2:
            warning = struct.unpack_from('>H', data, 1 + sn_len)[0]
        tlvs = parse_tlvs(data[1 + sn_len + 2:])
        status = 'online'
        if TLV_USER_STATUS in tlvs and len(tlvs[TLV_USER_STATUS]) >= 4:
            flags = struct.unpack('>I', tlvs[TLV_USER_STATUS])[0]
            hi = (flags >> 16) & 0xFFFF
            lo = flags & 0xFFFF
            if lo & STATUS_AWAY:
                status = 'away'
            elif lo & STATUS_INVISIBLE:
                status = 'invisible'
        self._buddies[sn] = {'status': status, 'warning': warning}
        if self.on_buddy_update:
            self.on_buddy_update(sn, status, True)

    def _on_buddy_offline(self, snac: Snac):
        data = snac.data
        if not data:
            return
        sn_len = data[0]
        sn = data[1:1 + sn_len].decode('utf-8', errors='replace')
        self._buddies.pop(sn, None)
        if self.on_buddy_update:
            self.on_buddy_update(sn, 'offline', False)

    def _on_recv_msg(self, snac: Snac):
        """Parse incoming IM (SNAC 0004/0007)."""
        data = snac.data
        if len(data) < 11:
            return
        # cookie (8 bytes) + channel (2 bytes)
        channel = struct.unpack_from('>H', data, 8)[0]
        if channel != 1:  # Only handle channel 1 (plain text)
            return
        offset = 10
        # screen name
        sn_len = data[offset]
        offset += 1
        sender = data[offset:offset + sn_len].decode('utf-8', errors='replace')
        offset += sn_len
        # warning level (2) + TLV count (2)
        if offset + 4 > len(data):
            return
        warning = struct.unpack_from('>H', data, offset)[0]
        offset += 2
        num_tlvs = struct.unpack_from('>H', data, offset)[0]
        offset += 2

        # Skip user info TLVs
        for _ in range(num_tlvs):
            if offset + 4 > len(data):
                break
            t, l = struct.unpack_from('>HH', data, offset)
            offset += 4 + l

        # Message TLVs
        msg_tlvs = parse_tlvs(data[offset:])
        msg_text = ''

        # TLV 0x0002 = message block
        if 0x0002 in msg_tlvs:
            mb = msg_tlvs[0x0002]
            # Message block: features TLV (0x0501) + text TLV (0x0101)
            inner = parse_tlvs(mb)
            if 0x0101 in inner:
                text_block = inner[0x0101]
                # First 4 bytes: charset + subcharset
                if len(text_block) > 4:
                    charset = struct.unpack_from('>H', text_block)[0]
                    raw = text_block[4:]
                    if charset == 0x0002:  # UTF-16 BE
                        try:
                            msg_text = raw.decode('utf-16-be')
                        except Exception:
                            msg_text = raw.decode('latin-1', errors='replace')
                    else:
                        msg_text = raw.decode('utf-8', errors='replace')
            elif 0x0101 not in inner and mb:
                # Fallback: try raw decode
                msg_text = mb.decode('utf-8', errors='replace')

        # Strip HTML tags (AIM messages are often HTML)
        msg_text = re.sub(r'<[^>]+>', '', msg_text).strip()

        if self.on_message and msg_text:
            self.on_message(sender, msg_text)

    # ── Public API ────────────────────────────

    def add_buddy(self, screen_name: str):
        """Add a buddy to the server-side buddy list."""
        if not self._bos_conn or not self._running:
            return
        sn = screen_name.encode('utf-8')
        data = bytes([len(sn)]) + sn
        self._bos_conn.send_snac(FAMILY_BUDDY, SNAC_BUDDY_ADD, data, req_id=self._next_req())

    def send_message(self, to: str, text: str):
        """Send an IM to a screen name."""
        if not self._bos_conn or not self._running:
            raise RuntimeError("Нет активного соединения")

        # Build ICBM SNAC 0004/0006
        cookie = int(time.time() * 1000).to_bytes(8, 'big')
        channel = struct.pack('>H', 0x0001)
        to_sn = to.encode('utf-8')
        sn_field = bytes([len(to_sn)]) + to_sn

        # Encode text as UTF-16 BE if non-ASCII, else ASCII
        try:
            raw_text = text.encode('ascii')
            charset = struct.pack('>HH', 0x0000, 0x0000)
        except UnicodeEncodeError:
            raw_text = text.encode('utf-16-be')
            charset = struct.pack('>HH', 0x0002, 0x0000)

        text_tlv = make_tlv(0x0101, charset + raw_text)
        features_tlv = make_tlv(0x0501, bytes([0x01, 0x01, 0x01, 0x02]))
        msg_block = features_tlv + text_tlv
        msg_tlv = make_tlv(0x0002, msg_block)
        ack_tlv = make_tlv(0x0003, b'')  # request ack

        data = cookie + channel + sn_field + msg_tlv + ack_tlv
        self._bos_conn.send_snac(FAMILY_ICBM, SNAC_ICBM_SEND_MSG, data, req_id=self._next_req())

    def set_status(self, status_text: str = '', away: bool = False):
        """Update away message / status."""
        if not self._bos_conn or not self._running:
            return
        if away and status_text:
            msg_tlv = make_tlv(0x0004, status_text.encode('utf-8'))
        else:
            msg_tlv = make_tlv(0x0004, b'')
        self._bos_conn.send_snac(FAMILY_LOCATION, SNAC_LOCATION_SET_INFO, msg_tlv, req_id=self._next_req())

    def disconnect(self):
        self._running = False
        if self._bos_conn:
            try:
                self._bos_conn.send_flap(FLAP_CHANNEL_CLOSCONN, b'')
            except Exception:
                pass
            self._bos_conn.close()

    def _report_status(self, msg: str):
        if self.on_status:
            self.on_status(msg)

    def _report_error(self, msg: str):
        if self.on_error:
            self.on_error(msg)
        else:
            print(f"ERROR: {msg}")


# ─────────────────────────────────────────────
#  GUI
# ─────────────────────────────────────────────

COLORS = {
    'bg':          '#0D0F14',
    'sidebar':     '#141720',
    'header':      '#1A1E2A',
    'input_bg':    '#1E2333',
    'accent':      '#4F8EF7',
    'accent2':     '#6C5FBC',
    'text':        '#E8EAF0',
    'text_dim':    '#6B7280',
    'text_muted':  '#3D4560',
    'online':      '#22C55E',
    'away':        '#F59E0B',
    'offline':     '#374151',
    'sent_bg':     '#1C3060',
    'recv_bg':     '#1A1E2A',
    'border':      '#252940',
    'error':       '#EF4444',
    'success':     '#22C55E',
    'white':       '#FFFFFF',
}

FONT_MAIN  = ('Consolas', 10)
FONT_BOLD  = ('Consolas', 10, 'bold')
FONT_TITLE = ('Consolas', 13, 'bold')
FONT_SMALL = ('Consolas', 9)
FONT_INPUT = ('Consolas', 11)


class LoginDialog(tk.Toplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.result = None
        self.title("OSCAR Chat — Подключение")
        self.resizable(False, False)
        self.configure(bg=COLORS['bg'])
        self.grab_set()
        self._build()
        self.protocol("WM_DELETE_WINDOW", self._cancel)
        self.update_idletasks()
        x = parent.winfo_rootx() + (parent.winfo_width() - self.winfo_width()) // 2
        y = parent.winfo_rooty() + (parent.winfo_height() - self.winfo_height()) // 2
        self.geometry(f"+{x}+{y}")

    def _build(self):
        pad = dict(padx=20, pady=6)

        title = tk.Label(self, text="◈  OSCAR CHAT", bg=COLORS['bg'],
                         fg=COLORS['accent'], font=('Consolas', 16, 'bold'))
        title.pack(pady=(24, 4))

        sub = tk.Label(self, text="Открытый клиент протокола OSCAR / AIM / ICQ",
                       bg=COLORS['bg'], fg=COLORS['text_dim'], font=FONT_SMALL)
        sub.pack(pady=(0, 16))

        frame = tk.Frame(self, bg=COLORS['sidebar'], bd=0, relief='flat')
        frame.pack(fill='x', padx=24, pady=4)

        fields = [
            ("Сервер",    "server",   "login.oscar.aol.com"),
            ("Порт",      "port",     "5190"),
            ("Никнейм",   "sn",       ""),
            ("Пароль",    "password", ""),
        ]
        self._vars = {}
        for label, key, default in fields:
            row = tk.Frame(frame, bg=COLORS['sidebar'])
            row.pack(fill='x', padx=16, pady=5)
            tk.Label(row, text=label, bg=COLORS['sidebar'], fg=COLORS['text_dim'],
                     font=FONT_SMALL, width=10, anchor='w').pack(side='left')
            var = tk.StringVar(value=default)
            self._vars[key] = var
            show = '*' if key == 'password' else ''
            ent = tk.Entry(row, textvariable=var, bg=COLORS['input_bg'],
                           fg=COLORS['text'], insertbackground=COLORS['accent'],
                           font=FONT_INPUT, bd=0, relief='flat',
                           show=show, width=28)
            ent.pack(side='left', padx=(8, 0), ipady=4)
            if key == 'sn':
                ent.focus_set()

        # ICQ mode checkbox
        self._icq_var = tk.BooleanVar(value=False)
        chk_frame = tk.Frame(self, bg=COLORS['bg'])
        chk_frame.pack(anchor='w', padx=40, pady=(8, 0))
        tk.Checkbutton(chk_frame, text="Режим ICQ (пароль roast вместо MD5)",
                       variable=self._icq_var, bg=COLORS['bg'], fg=COLORS['text_dim'],
                       selectcolor=COLORS['input_bg'], activebackground=COLORS['bg'],
                       font=FONT_SMALL).pack(side='left')

        btn_frame = tk.Frame(self, bg=COLORS['bg'])
        btn_frame.pack(pady=20)

        tk.Button(btn_frame, text="Подключиться", command=self._ok,
                  bg=COLORS['accent'], fg=COLORS['white'],
                  font=FONT_BOLD, bd=0, relief='flat', padx=20, pady=8,
                  cursor='hand2', activebackground='#3B78E7',
                  activeforeground=COLORS['white']).pack(side='left', padx=8)

        tk.Button(btn_frame, text="Отмена", command=self._cancel,
                  bg=COLORS['header'], fg=COLORS['text_dim'],
                  font=FONT_BOLD, bd=0, relief='flat', padx=20, pady=8,
                  cursor='hand2').pack(side='left', padx=8)

        self.bind('<Return>', lambda e: self._ok())
        self.bind('<Escape>', lambda e: self._cancel())

    def _ok(self):
        server = self._vars['server'].get().strip()
        port_s = self._vars['port'].get().strip()
        sn = self._vars['sn'].get().strip()
        pw = self._vars['password'].get()
        if not server or not sn or not pw:
            messagebox.showerror("Ошибка", "Заполните все поля", parent=self)
            return
        try:
            port = int(port_s)
        except ValueError:
            messagebox.showerror("Ошибка", "Порт должен быть числом", parent=self)
            return
        self.result = (server, port, sn, pw, self._icq_var.get())
        self.destroy()

    def _cancel(self):
        self.result = None
        self.destroy()


class ChatApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("OSCAR Chat")
        self.geometry("980x680")
        self.minsize(700, 500)
        self.configure(bg=COLORS['bg'])
        self._client: Optional[OscarClient] = None
        self._active_chat: Optional[str] = None
        self._chats: Dict[str, List[tuple]] = {}  # sn -> [(sender, text, ts)]
        self._buddies: Dict[str, str] = {}  # sn -> status
        self._queue = queue.Queue()
        self._build_ui()
        self._poll_queue()
        self.after(100, self._show_login)

    # ── UI Construction ───────────────────────

    def _build_ui(self):
        # ── Header ──
        header = tk.Frame(self, bg=COLORS['header'], height=48)
        header.pack(fill='x', side='top')
        header.pack_propagate(False)

        tk.Label(header, text="◈ OSCAR CHAT", bg=COLORS['header'],
                 fg=COLORS['accent'], font=FONT_TITLE).pack(side='left', padx=16)

        self._status_lbl = tk.Label(header, text="● Отключено",
                                    bg=COLORS['header'], fg=COLORS['text_dim'],
                                    font=FONT_SMALL)
        self._status_lbl.pack(side='left', padx=8)

        # Buttons
        btn_cfg = dict(bg=COLORS['header'], fg=COLORS['text_dim'],
                       font=FONT_SMALL, bd=0, relief='flat',
                       cursor='hand2', activebackground=COLORS['input_bg'])
        self._btn_connect = tk.Button(header, text="[подключиться]",
                                      command=self._show_login, **btn_cfg)
        self._btn_connect.pack(side='right', padx=4)
        self._btn_disconnect = tk.Button(header, text="[отключиться]",
                                          command=self._disconnect, **btn_cfg,
                                          state='disabled')
        self._btn_disconnect.pack(side='right', padx=4)
        self._btn_add_buddy = tk.Button(header, text="[+ контакт]",
                                         command=self._add_buddy_dialog, **btn_cfg,
                                         state='disabled')
        self._btn_add_buddy.pack(side='right', padx=4)
        self._btn_new_chat = tk.Button(header, text="[новый чат]",
                                        command=self._new_chat_dialog, **btn_cfg,
                                        state='disabled')
        self._btn_new_chat.pack(side='right', padx=4)

        # ── Main area ──
        main = tk.Frame(self, bg=COLORS['bg'])
        main.pack(fill='both', expand=True)

        # Sidebar
        sidebar = tk.Frame(main, bg=COLORS['sidebar'], width=200)
        sidebar.pack(fill='y', side='left')
        sidebar.pack_propagate(False)

        tk.Label(sidebar, text="КОНТАКТЫ", bg=COLORS['sidebar'],
                 fg=COLORS['text_muted'], font=FONT_SMALL).pack(anchor='w', padx=12, pady=(12, 4))

        self._buddy_list = tk.Listbox(sidebar, bg=COLORS['sidebar'],
                                       fg=COLORS['text'], font=FONT_SMALL,
                                       bd=0, relief='flat', selectbackground=COLORS['accent2'],
                                       selectforeground=COLORS['white'],
                                       activestyle='none', highlightthickness=0)
        self._buddy_list.pack(fill='both', expand=True, padx=0, pady=0)
        self._buddy_list.bind('<Double-Button-1>', self._buddy_double_click)

        # Divider
        tk.Frame(main, bg=COLORS['border'], width=1).pack(fill='y', side='left')

        # Chat panel
        chat_panel = tk.Frame(main, bg=COLORS['bg'])
        chat_panel.pack(fill='both', expand=True, side='left')

        # Chat header
        self._chat_header = tk.Frame(chat_panel, bg=COLORS['header'], height=38)
        self._chat_header.pack(fill='x')
        self._chat_header.pack_propagate(False)
        self._chat_title = tk.Label(self._chat_header, text="Выберите контакт для начала чата",
                                     bg=COLORS['header'], fg=COLORS['text_dim'],
                                     font=FONT_BOLD)
        self._chat_title.pack(side='left', padx=14)

        # Message area
        self._msg_area = scrolledtext.ScrolledText(
            chat_panel, state='disabled',
            bg=COLORS['bg'], fg=COLORS['text'],
            font=FONT_MAIN, bd=0, relief='flat',
            wrap='word', padx=14, pady=10,
            insertbackground=COLORS['accent'],
            highlightthickness=0,
            spacing3=4
        )
        self._msg_area.pack(fill='both', expand=True)
        self._msg_area.tag_configure('sender_me',  foreground=COLORS['accent'],   font=FONT_BOLD)
        self._msg_area.tag_configure('sender_them', foreground=COLORS['accent2'], font=FONT_BOLD)
        self._msg_area.tag_configure('msg_me',      foreground='#C0D8FF')
        self._msg_area.tag_configure('msg_them',    foreground=COLORS['text'])
        self._msg_area.tag_configure('timestamp',   foreground=COLORS['text_muted'], font=FONT_SMALL)
        self._msg_area.tag_configure('system',      foreground=COLORS['text_muted'],
                                      font=('Consolas', 9, 'italic'))
        self._msg_area.tag_configure('error_msg',   foreground=COLORS['error'])

        # Input area
        input_frame = tk.Frame(chat_panel, bg=COLORS['header'], pady=8)
        input_frame.pack(fill='x')

        self._input = tk.Text(input_frame, height=3, bg=COLORS['input_bg'],
                               fg=COLORS['text'], insertbackground=COLORS['accent'],
                               font=FONT_INPUT, bd=0, relief='flat',
                               wrap='word', padx=10, pady=8,
                               highlightthickness=0)
        self._input.pack(side='left', fill='x', expand=True, padx=(12, 8))
        self._input.bind('<Return>', self._send_message)
        self._input.bind('<Shift-Return>', lambda e: None)  # allow newlines

        self._send_btn = tk.Button(input_frame, text="⏎ отправить",
                                    command=lambda: self._send_message(None),
                                    bg=COLORS['accent'], fg=COLORS['white'],
                                    font=FONT_BOLD, bd=0, relief='flat',
                                    padx=14, pady=8, cursor='hand2',
                                    activebackground='#3B78E7',
                                    activeforeground=COLORS['white'],
                                    state='disabled')
        self._send_btn.pack(side='right', padx=(0, 12))

        hint = tk.Label(input_frame, text="Enter — отправить  |  Shift+Enter — новая строка",
                        bg=COLORS['header'], fg=COLORS['text_muted'], font=FONT_SMALL)
        hint.pack(side='bottom', pady=(0, 2))

    # ── Login / connect ───────────────────────

    def _show_login(self):
        dlg = LoginDialog(self)
        self.wait_window(dlg)
        if dlg.result:
            server, port, sn, pw, icq_mode = dlg.result
            self._do_connect(server, port, sn, pw, icq_mode)

    def _do_connect(self, server, port, sn, pw, icq_mode):
        self._set_status(f"Подключение к {server}:{port}...", COLORS['away'])
        self._client = OscarClient(
            server=server, port=port,
            screen_name=sn, password=pw,
            on_message=lambda s, t: self._queue.put(('msg', s, t)),
            on_buddy_update=lambda s, st, on: self._queue.put(('buddy', s, st, on)),
            on_status=lambda m: self._queue.put(('status', m)),
            on_error=lambda m: self._queue.put(('error', m)),
            use_icq=icq_mode
        )
        self._me = sn
        t = threading.Thread(target=self._connect_thread, daemon=True)
        t.start()

    def _connect_thread(self):
        try:
            self._client.connect()
            self._queue.put(('connected',))
        except Exception as e:
            self._queue.put(('error', str(e)))

    def _disconnect(self):
        if self._client:
            self._client.disconnect()
            self._client = None
        self._set_status("● Отключено", COLORS['text_dim'])
        self._btn_connect.config(state='normal')
        self._btn_disconnect.config(state='disabled')
        self._btn_add_buddy.config(state='disabled')
        self._btn_new_chat.config(state='disabled')
        self._send_btn.config(state='disabled')
        self._append_system("Отключено от сервера.")

    # ── Queue polling ─────────────────────────

    def _poll_queue(self):
        try:
            while True:
                item = self._queue.get_nowait()
                event = item[0]
                if event == 'connected':
                    self._on_connected()
                elif event == 'msg':
                    self._on_message(item[1], item[2])
                elif event == 'buddy':
                    self._on_buddy_update(item[1], item[2], item[3])
                elif event == 'status':
                    self._on_status_update(item[1])
                elif event == 'error':
                    self._on_error(item[1])
        except queue.Empty:
            pass
        self.after(50, self._poll_queue)

    def _on_connected(self):
        self._set_status(f"● {self._me}", COLORS['online'])
        self._btn_connect.config(state='disabled')
        self._btn_disconnect.config(state='normal')
        self._btn_add_buddy.config(state='normal')
        self._btn_new_chat.config(state='normal')

    def _on_message(self, sender: str, text: str):
        ts = time.strftime('%H:%M')
        if sender not in self._chats:
            self._chats[sender] = []
        self._chats[sender].append((sender, text, ts))
        self._update_buddy_unread(sender)
        if self._active_chat == sender:
            self._append_message(sender, text, ts, is_me=False)
        else:
            self._append_system(f"Новое сообщение от {sender}")

    def _on_buddy_update(self, sn: str, status: str, online: bool):
        self._buddies[sn] = status if online else 'offline'
        self._refresh_buddy_list()

    def _on_status_update(self, msg: str):
        if '✓' in msg or 'активен' in msg.lower():
            color = COLORS['online']
        elif 'Ошибка' in msg or 'отключ' in msg.lower():
            color = COLORS['error']
        else:
            color = COLORS['away']
        self._set_status(f"● {msg}", color)

    def _on_error(self, msg: str):
        self._set_status(f"✗ {msg}", COLORS['error'])
        self._append_system(f"ОШИБКА: {msg}", error=True)
        messagebox.showerror("Ошибка соединения", msg, parent=self)
        self._btn_connect.config(state='normal')
        self._btn_disconnect.config(state='disabled')
        self._btn_add_buddy.config(state='disabled')
        self._btn_new_chat.config(state='disabled')
        self._send_btn.config(state='disabled')

    # ── Message display ───────────────────────

    def _append_message(self, sender: str, text: str, ts: str, is_me: bool):
        area = self._msg_area
        area.config(state='normal')
        tag_s = 'sender_me' if is_me else 'sender_them'
        tag_m = 'msg_me' if is_me else 'msg_them'
        prefix = '→ ' if is_me else '← '
        area.insert('end', f"\n{prefix}", 'timestamp')
        area.insert('end', sender, tag_s)
        area.insert('end', f"  {ts}\n", 'timestamp')
        area.insert('end', f"  {text}\n", tag_m)
        area.config(state='disabled')
        area.see('end')

    def _append_system(self, text: str, error: bool = False):
        area = self._msg_area
        area.config(state='normal')
        tag = 'error_msg' if error else 'system'
        area.insert('end', f"  ⋯ {text}\n", tag)
        area.config(state='disabled')
        area.see('end')

    def _load_chat(self, sn: str):
        self._msg_area.config(state='normal')
        self._msg_area.delete('1.0', 'end')
        self._msg_area.config(state='disabled')
        if sn in self._chats:
            for sender, text, ts in self._chats[sn]:
                is_me = (sender == self._me)
                self._append_message(sender, text, ts, is_me)

    # ── Buddy list UI ─────────────────────────

    def _refresh_buddy_list(self):
        lb = self._buddy_list
        sel = lb.curselection()
        lb.delete(0, 'end')
        order = {'online': 0, 'away': 1, 'offline': 2}
        for sn in sorted(self._buddies, key=lambda s: order.get(self._buddies[s], 3)):
            status = self._buddies[sn]
            icon = {'online': '●', 'away': '◐', 'offline': '○'}.get(status, '?')
            lb.insert('end', f" {icon} {sn}")
            color = {'online': COLORS['online'], 'away': COLORS['away'],
                     'offline': COLORS['text_muted']}.get(status, COLORS['text_dim'])
            lb.itemconfig('end', fg=color)

    def _update_buddy_unread(self, sn: str):
        if sn not in self._buddies:
            self._buddies[sn] = 'unknown'
            self._refresh_buddy_list()

    def _buddy_double_click(self, event):
        sel = self._buddy_list.curselection()
        if not sel:
            return
        text = self._buddy_list.get(sel[0]).strip()
        # Remove status icon
        sn = text.split(' ', 1)[-1].strip() if ' ' in text else text
        self._open_chat(sn)

    def _open_chat(self, sn: str):
        self._active_chat = sn
        self._chat_title.config(text=f"  {sn}  [{self._buddies.get(sn, '?')}]",
                                 fg=COLORS['text'])
        if sn not in self._chats:
            self._chats[sn] = []
        self._load_chat(sn)
        self._send_btn.config(state='normal')
        self._input.focus_set()

    # ── Input handling ────────────────────────

    def _send_message(self, event):
        if event and not (event.state & 0x1):  # Shift not held
            pass
        elif event:
            return  # Shift+Enter: insert newline
        if not self._active_chat or not self._client:
            return 'break'
        text = self._input.get('1.0', 'end-1c').strip()
        if not text:
            return 'break'
        self._input.delete('1.0', 'end')
        ts = time.strftime('%H:%M')
        try:
            self._client.send_message(self._active_chat, text)
            self._chats[self._active_chat].append((self._me, text, ts))
            self._append_message(self._me, text, ts, is_me=True)
        except Exception as e:
            self._append_system(f"Ошибка отправки: {e}", error=True)
        return 'break'

    # ── Dialogs ───────────────────────────────

    def _add_buddy_dialog(self):
        sn = simpledialog.askstring("Добавить контакт",
                                     "Введите никнейм / UIN:",
                                     parent=self)
        if sn and sn.strip():
            sn = sn.strip()
            self._buddies[sn] = 'offline'
            self._refresh_buddy_list()
            if self._client:
                self._client.add_buddy(sn)

    def _new_chat_dialog(self):
        sn = simpledialog.askstring("Новый чат",
                                     "Введите никнейм / UIN получателя:",
                                     parent=self)
        if sn and sn.strip():
            sn = sn.strip()
            if sn not in self._buddies:
                self._buddies[sn] = 'offline'
                self._refresh_buddy_list()
            self._open_chat(sn)

    # ── Helpers ───────────────────────────────

    def _set_status(self, text: str, color: str = COLORS['text_dim']):
        self._status_lbl.config(text=text, fg=color)

    def on_closing(self):
        if self._client:
            self._client.disconnect()
        self.destroy()


# ─────────────────────────────────────────────
#  Entry point
# ─────────────────────────────────────────────

if __name__ == '__main__':
    app = ChatApp()
    app.protocol("WM_DELETE_WINDOW", app.on_closing)
    app.mainloop()
