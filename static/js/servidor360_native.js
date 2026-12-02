/**
 * SERVIDOR 360 — Cliente Nativo PWA (Web Push VAPID + Passkey / WebAuthn)
 * Compatível com Android (Chrome/Edge), iOS (Safari 16.4+ PWA instalado) e Desktop.
 */
(function (window) {
    'use strict';

    function getCsrfToken() {
        const meta = document.querySelector('meta[name="csrf-token"]');
        return meta ? meta.getAttribute('content') : '';
    }

    function b64urlToUint8Array(base64url) {
        const padding = '='.repeat((4 - (base64url.length % 4)) % 4);
        const base64 = (base64url + padding).replace(/-/g, '+').replace(/_/g, '/');
        const raw = window.atob(base64);
        const out = new Uint8Array(raw.length);
        for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
        return out;
    }

    function bufferToB64url(buf) {
        const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
        let binary = '';
        for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
        return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    }

    // ==================== 1. WEB PUSH (NOTIFICAÇÕES REAIS) ====================

    function pushSuportado() {
        return ('serviceWorker' in navigator) && ('PushManager' in window) && ('Notification' in window);
    }

    async function verificarStatusPushLocal() {
        if (!pushSuportado()) return { supported: false, subscribed: false, permission: 'unsupported' };
        try {
            const reg = await navigator.serviceWorker.ready;
            const sub = await reg.pushManager.getSubscription();
            return {
                supported: true,
                subscribed: Boolean(sub),
                permission: Notification.permission,
                endpoint: sub ? sub.endpoint : null,
            };
        } catch (e) {
            return { supported: true, subscribed: false, permission: Notification.permission };
        }
    }

    async function ativarPushServidor360() {
        if (!pushSuportado()) {
            const isIOS = /iPad|iPhone|iPod/.test(navigator.userAgent);
            if (isIOS) {
                throw new Error('No iPhone, primeiro instale o SERVIDOR 360 na Tela de Início (Compartilhar → Adicionar à Tela de Início) e abra pelo ícone para ativar notificações.');
            }
            throw new Error('Este navegador não suporta notificações Push.');
        }

        const perm = await Notification.requestPermission();
        if (perm !== 'granted') {
            throw new Error('Permissão de notificação negada. Libere as notificações nas configurações do navegador.');
        }

        const reg = await navigator.serviceWorker.register('/app-servidor/sw.js', { scope: '/app-servidor/' });
        await navigator.serviceWorker.ready;

        const keyResp = await fetch('/app-servidor/api/push/public-key', { cache: 'no-store' });
        const keyData = await keyResp.json();
        if (!keyResp.ok || !keyData.success || !keyData.public_key) {
            throw new Error(keyData.message || 'Não foi possível obter a chave pública de notificações.');
        }

        let sub = await reg.pushManager.getSubscription();
        if (!sub) {
            sub = await reg.pushManager.subscribe({
                userVisibleOnly: true,
                applicationServerKey: b64urlToUint8Array(keyData.public_key),
            });
        }

        const saveResp = await fetch('/app-servidor/api/push/inscrever', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': getCsrfToken(),
            },
            body: JSON.stringify({ subscription: sub.toJSON() }),
        });
        const saveData = await saveResp.json();
        if (!saveResp.ok || !saveData.success) {
            throw new Error(saveData.message || 'Falha ao salvar inscrição de notificação.');
        }
        return saveData;
    }

    async function desativarPushServidor360() {
        let endpoint = '';
        if (pushSuportado()) {
            const reg = await navigator.serviceWorker.ready;
            const sub = await reg.pushManager.getSubscription();
            if (sub) {
                endpoint = sub.endpoint;
                await sub.unsubscribe();
            }
        }
        const resp = await fetch('/app-servidor/api/push/cancelar', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': getCsrfToken(),
            },
            body: JSON.stringify({ endpoint }),
        });
        return resp.json();
    }

    // ==================== 2. PASSKEY / WEBAUTHN (DIGITAL / FACEID) ====================

    function passkeySuportado() {
        return Boolean(window.PublicKeyCredential && navigator.credentials);
    }

    async function cadastrarPasskeyServidor360() {
        if (!passkeySuportado()) {
            throw new Error('Este aparelho ou navegador não suporta login por Digital/FaceID (WebAuthn).');
        }
        const optResp = await fetch('/app-servidor/api/passkey/registrar/opcoes', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': getCsrfToken(),
            },
            body: JSON.stringify({}),
        });
        const optData = await optResp.json();
        if (!optResp.ok || !optData.success) {
            throw new Error(optData.message || 'Não foi possível iniciar o cadastro biométrico.');
        }

        const pubKey = optData.options;
        pubKey.challenge = b64urlToUint8Array(pubKey.challenge);
        pubKey.user.id = b64urlToUint8Array(pubKey.user.id);
        if (Array.isArray(pubKey.excludeCredentials)) {
            pubKey.excludeCredentials = pubKey.excludeCredentials.map((c) => ({
                ...c,
                id: b64urlToUint8Array(c.id),
            }));
        }

        let cred;
        try {
            cred = await navigator.credentials.create({ publicKey: pubKey });
        } catch (err) {
            if (err && err.name === 'InvalidStateError') {
                throw new Error('Este aparelho já possui Digital/FaceID cadastrada para sua conta.');
            }
            if (err && err.name === 'NotAllowedError') {
                throw new Error('Cadastro biométrico cancelado ou não autorizado no aparelho.');
            }
            throw new Error(err.message || 'Não foi possível capturar a biometria do aparelho.');
        }

        if (!cred) throw new Error('Nenhuma credencial retornada pelo aparelho.');

        const payload = {
            id: cred.id,
            rawId: bufferToB64url(cred.rawId),
            type: cred.type,
            response: {
                clientDataJSON: bufferToB64url(cred.response.clientDataJSON),
                attestationObject: bufferToB64url(cred.response.attestationObject),
                transports: typeof cred.response.getTransports === 'function' ? cred.response.getTransports() : [],
            },
        };

        const verResp = await fetch('/app-servidor/api/passkey/registrar/verificar', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': getCsrfToken(),
            },
            body: JSON.stringify({ credential: payload }),
        });
        const verData = await verResp.json();
        if (!verResp.ok || !verData.success) {
            throw new Error(verData.message || 'Falha ao confirmar a Digital/FaceID.');
        }
        return verData;
    }

    async function entrarComPasskeyServidor360(cpfOpcional) {
        if (!passkeySuportado()) {
            throw new Error('Seu aparelho não suporta desbloqueio biométrico WebAuthn.');
        }
        const optResp = await fetch('/app-servidor/api/passkey/login/opcoes', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': getCsrfToken(),
            },
            body: JSON.stringify({ cpf: (cpfOpcional || '').trim() }),
        });
        const optData = await optResp.json();
        if (!optResp.ok || !optData.success) {
            throw new Error(optData.message || 'Não foi possível iniciar o acesso por Digital/FaceID.');
        }

        const pubKey = optData.options;
        pubKey.challenge = b64urlToUint8Array(pubKey.challenge);
        if (Array.isArray(pubKey.allowCredentials)) {
            pubKey.allowCredentials = pubKey.allowCredentials.map((c) => ({
                ...c,
                id: b64urlToUint8Array(c.id),
            }));
        }

        let assertion;
        try {
            assertion = await navigator.credentials.get({ publicKey: pubKey });
        } catch (err) {
            if (err && err.name === 'NotAllowedError') {
                throw new Error('Verificação por Digital/FaceID cancelada.');
            }
            throw new Error(err.message || 'Falha ao ler biometria do aparelho.');
        }

        if (!assertion) throw new Error('Autenticação biométrica não concluída.');

        const payload = {
            id: assertion.id,
            rawId: bufferToB64url(assertion.rawId),
            type: assertion.type,
            response: {
                clientDataJSON: bufferToB64url(assertion.response.clientDataJSON),
                authenticatorData: bufferToB64url(assertion.response.authenticatorData),
                signature: bufferToB64url(assertion.response.signature),
                userHandle: assertion.response.userHandle ? bufferToB64url(assertion.response.userHandle) : null,
            },
        };

        const verResp = await fetch('/app-servidor/api/passkey/login/verificar', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': getCsrfToken(),
            },
            body: JSON.stringify({ credential: payload }),
        });
        const verData = await verResp.json();
        if (!verResp.ok || !verData.success) {
            throw new Error(verData.message || 'Biometria não reconhecida.');
        }
        window.location.href = verData.redirect || '/app-servidor/inicio';
        return verData;
    }

    async function removerPasskeyServidor360(pkId) {
        const resp = await fetch(`/app-servidor/api/passkey/remover/${pkId}`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': getCsrfToken(),
            },
            body: JSON.stringify({}),
        });
        const data = await resp.json();
        if (!resp.ok || !data.success) {
            throw new Error(data.message || 'Não foi possível remover o dispositivo.');
        }
        return data;
    }

    window.Servidor360Native = {
        pushSuportado,
        verificarStatusPushLocal,
        ativarPushServidor360,
        desativarPushServidor360,
        passkeySuportado,
        cadastrarPasskeyServidor360,
        entrarComPasskeyServidor360,
        removerPasskeyServidor360,
    };
})(window);
