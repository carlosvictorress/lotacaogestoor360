"""
Serviço Nativo PWA — Web Push (VAPID) + Passkey / WebAuthn (Digital e FaceID)
=============================================================================
Fornece:
1. Geração automática e segura de par de chaves VAPID (ECDSA P-256) com cifra
   AES-256-GCM da chave privada para persistência em banco (compatível com Railway).
2. Envio de Notificações Push reais (RFC 8291/8292 via pywebpush) para Android,
   iOS (PWA instalado) e Desktop, com limpeza automática de inscrições expiradas (404/410).
3. Registro e Autenticação FIDO2 / WebAuthn (Passkeys de plataforma: Digital / FaceID)
   com verificação criptográfica completa via Duo Labs `webauthn`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pywebpush import WebPushException, webpush
import webauthn
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticatorAttachment,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)


# ==============================================================================
# 1. CIFRAGEM LOCAL DE CHAVE PRIVADA VAPID (AES-256-GCM)
# ==============================================================================


def _derive_aes_key(secret_key: str) -> bytes:
    return hashlib.sha256(f"SERVIDOR360_VAPID::{secret_key}".encode("utf-8")).digest()


def criptografar_segredo(texto_plano: str, secret_key: str) -> str:
    key = _derive_aes_key(secret_key)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, texto_plano.encode("utf-8"), None)
    return base64.b64encode(nonce + ct).decode("utf-8")


def descriptografar_segredo(blob_b64: str, secret_key: str) -> str:
    raw = base64.b64decode(blob_b64.encode("utf-8"))
    nonce, ct = raw[:12], raw[12:]
    key = _derive_aes_key(secret_key)
    return AESGCM(key).decrypt(nonce, ct, None).decode("utf-8")


# ==============================================================================
# 2. GERAÇÃO E ENVIO DE WEB PUSH (VAPID)
# ==============================================================================


def gerar_par_chaves_vapid() -> Tuple[str, str]:
    """
    Gera par de chaves ECDSA P-256 para Web Push VAPID:
    - public_b64url: 65 bytes uncompressed point (0x04 || X || Y) em Base64URL sem padding
      (exatamente o formato exigido por `PushManager.subscribe({ applicationServerKey })`).
    - private_pem: chave privada em PEM PKCS8 (aceita diretamente por `pywebpush`).
    """
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    public_b64url = bytes_to_base64url(pub_bytes)
    private_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    return public_b64url, private_pem


def enviar_web_push_unico(
    endpoint: str,
    p256dh: str,
    auth: str,
    titulo: str,
    mensagem: str,
    url_destino: str = "/app-servidor/inicio",
    tag: str = "servidor360",
    vapid_private_pem: str = "",
    vapid_subject: str = "mailto:suporte@gestoor360.com.br",
) -> Tuple[bool, bool, str]:
    """
    Envia uma notificação Web Push criptografada para um único aparelho.
    Retorna (enviado_ok, inscricao_expirada, detalhe).
    """
    if not endpoint or not p256dh or not auth or not vapid_private_pem:
        return False, False, "Parâmetros de push incompletos."

    payload = json.dumps(
        {
            "title": (titulo or "SERVIDOR 360")[:100],
            "body": (mensagem or "")[:240],
            "url": url_destino or "/app-servidor/inicio",
            "tag": tag or "servidor360",
            "icon": "/static/pwa/icon-192.png",
            "badge": "/static/pwa/icon-192.png",
            "vibrate": [180, 70, 180],
        },
        ensure_ascii=False,
    )

    try:
        webpush(
            subscription_info={
                "endpoint": endpoint,
                "keys": {"p256dh": p256dh, "auth": auth},
            },
            data=payload,
            vapid_private_key=vapid_private_pem,
            vapid_claims={"sub": vapid_subject},
            ttl=86400,
            headers={"Urgency": "high"},
            timeout=8,
        )
        return True, False, "OK"
    except WebPushException as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        expirada = status_code in (404, 410)
        return False, expirada, f"HTTP {status_code}: {exc}"
    except Exception as exc:
        return False, False, str(exc)


# ==============================================================================
# 3. PASSKEY / WEBAUTHN (DIGITAL / FACEID DO CELULAR)
# ==============================================================================


def resolver_rp_e_origin(req: Any) -> Tuple[str, str]:
    """
    Extrai `rp_id` (domínio sem porta) e `origin` (esquema + host) respeitando
    proxy reverso HTTPS (Railway / Cloudflare).
    """
    proto = (req.headers.get("X-Forwarded-Proto") or req.scheme or "https").split(",")[0].strip().lower()
    host = (req.headers.get("X-Forwarded-Host") or req.host or "localhost").split(",")[0].strip()

    # Garante esquema correto em localhost
    parsed = urlparse(f"{proto}://{host}")
    rp_id = (parsed.hostname or "localhost").lower()
    if rp_id in ("localhost", "127.0.0.1"):
        origin = f"{proto}://{host}"
    else:
        origin = f"https://{host}" if proto == "https" else f"{proto}://{host}"
    return rp_id, origin


def detectar_nome_dispositivo(user_agent: str) -> str:
    ua = (user_agent or "").lower()
    if "iphone" in ua:
        return "iPhone (FaceID / TouchID)"
    if "ipad" in ua:
        return "iPad (FaceID / TouchID)"
    if "android" in ua:
        return "Celular Android (Digital / Facial)"
    if "windows" in ua:
        return "Windows Hello"
    if "mac os" in ua or "macintosh" in ua:
        return "Mac (TouchID)"
    return "Dispositivo Biométrico"


def gerar_opcoes_registro_passkey(
    funcionario_id: int,
    cpf_formatado: str,
    nome_completo: str,
    credenciais_existentes_b64: List[str],
    rp_id: str,
) -> Tuple[Dict[str, Any], str]:
    """Gera opções WebAuthn para cadastrar a Digital / FaceID do aparelho."""
    exclude_creds = []
    for cid_b64 in credenciais_existentes_b64 or []:
        try:
            exclude_creds.append(
                PublicKeyCredentialDescriptor(id=base64url_to_bytes(cid_b64))
            )
        except Exception:
            continue

    options = webauthn.generate_registration_options(
        rp_id=rp_id,
        rp_name="SERVIDOR 360",
        user_id=f"servidor-{funcionario_id}".encode("utf-8"),
        user_name=cpf_formatado or f"servidor-{funcionario_id}",
        user_display_name=(nome_completo or "Servidor Municipal")[:80],
        exclude_credentials=exclude_creds,
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.PLATFORM,
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        timeout=60000,
    )
    challenge_b64 = bytes_to_base64url(options.challenge)
    options_dict = json.loads(webauthn.options_to_json(options))
    return options_dict, challenge_b64


def verificar_registro_passkey(
    credential_json: Dict[str, Any],
    expected_challenge_b64: str,
    rp_id: str,
    expected_origin: str,
) -> Dict[str, Any]:
    """Verifica criptograficamente a resposta de registro do autenticador (Digital/FaceID)."""
    verified = webauthn.verify_registration_response(
        credential=credential_json,
        expected_challenge=base64url_to_bytes(expected_challenge_b64),
        expected_rp_id=rp_id,
        expected_origin=expected_origin,
        require_user_presence=True,
        require_user_verification=True,
    )
    return {
        "credential_id": bytes_to_base64url(verified.credential_id),
        "public_key_b64": bytes_to_base64url(verified.credential_public_key),
        "sign_count": int(verified.sign_count or 0),
        "aaguid": str(verified.aaguid or "")[:64],
    }


def gerar_opcoes_login_passkey(
    credenciais_permitidas_b64: List[str],
    rp_id: str,
) -> Tuple[Dict[str, Any], str]:
    """
    Gera opções WebAuthn para login em 1 toque via Digital / FaceID.
    Se `credenciais_permitidas_b64` estiver vazio, permite login discoverable (sem digitar CPF).
    """
    allow_creds = []
    for cid_b64 in credenciais_permitidas_b64 or []:
        try:
            allow_creds.append(
                PublicKeyCredentialDescriptor(id=base64url_to_bytes(cid_b64))
            )
        except Exception:
            continue

    options = webauthn.generate_authentication_options(
        rp_id=rp_id,
        allow_credentials=allow_creds if allow_creds else None,
        user_verification=UserVerificationRequirement.REQUIRED,
        timeout=60000,
    )
    challenge_b64 = bytes_to_base64url(options.challenge)
    options_dict = json.loads(webauthn.options_to_json(options))
    return options_dict, challenge_b64


def verificar_login_passkey(
    credential_json: Dict[str, Any],
    expected_challenge_b64: str,
    rp_id: str,
    expected_origin: str,
    public_key_b64: str,
    current_sign_count: int,
) -> int:
    """Verifica assinatura FIDO2/WebAuthn da Digital/FaceID e retorna o novo sign_count."""
    verified = webauthn.verify_authentication_response(
        credential=credential_json,
        expected_challenge=base64url_to_bytes(expected_challenge_b64),
        expected_rp_id=rp_id,
        expected_origin=expected_origin,
        credential_public_key=base64url_to_bytes(public_key_b64),
        credential_current_sign_count=int(current_sign_count or 0),
        require_user_verification=True,
    )
    return int(verified.new_sign_count or 0)
