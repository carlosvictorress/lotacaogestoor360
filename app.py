print("ALERTA: EU ESTOU EDITANDO O ARQUIVO CERTO!!!")
import os
import csv
import io
import uuid
import locale
import pdfplumber
import pandas as pd
import math
import re  # <--- ADICIONE ESTA LINHA AQUI
import base64
import pytz
from datetime import datetime, timedelta, date
import sqlite3
import json
import hmac
import secrets

from flask import Flask, render_template, request, redirect, url_for, flash, Response, has_request_context, session, jsonify, send_file, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager,
    UserMixin,
    login_user,
    login_required,
    logout_user,
    current_user,
)
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from sqlalchemy import func, text, event
import backup_service
import security
import prefeito_service
import ficha_service
import eleitoral_service
import sms_service
import gestoor_sign_pdf
import gestoor_sign_service
import app_servidor_service
import pwa_native_service
import contrato_template_service
import educacao_indicadores_service
import exercicios_service

load_dotenv()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "chave_secreta_local")
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=15)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(
    os.getenv("RAILWAY_ENVIRONMENT")
    or os.getenv("RAILWAY_STATIC_URL")
    or os.getenv("FLASK_ENV") == "production"
)

@app.before_request
def security_before_request():
    # 1. Mantém sessão ativa e bloqueia contas desativadas imediatamente
    if current_user and current_user.is_authenticated:
        if getattr(current_user, "ativo", True) is False:
            logout_user()
            flash("Sua conta foi desativada pelo administrador.", "error")
            return redirect(url_for("login"))
        session.permanent = True
        session.modified = True

    # 2. Validação CSRF global para requisições mutáveis autenticadas
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        if not security.is_csrf_exempt(request.path):
            # Exige CSRF em todas as rotas autenticadas (admin ou App do Servidor) e no /login com sessão CSRF
            needs_csrf = (
                current_user.is_authenticated
                or bool(session.get("app_servidor_id"))
                or (
                    (request.path == "/login" or request.path.startswith("/app-servidor/"))
                    and bool(session.get("_csrf_token"))
                )
            )
            if needs_csrf and not security.validate_csrf_request():
                is_api = request.path.startswith("/api/") or request.is_json
                if is_api:
                    return jsonify({
                        "success": False,
                        "message": "Token de segurança (CSRF) inválido ou expirado. Recarregue a página.",
                    }), 400
                flash("Sessão de formulário expirada (CSRF). Tente novamente.", "error")
                return redirect(request.referrer or url_for("index"))


@app.after_request
def security_after_request(response):
    response = security.apply_security_headers(response)
    # Cache agressivo para modelos de IA e face-api.js locais (evita re-download nas escolas)
    if request.path.startswith("/static/models/") or request.path == "/static/js/face-api.js":
        response.headers["Cache-Control"] = "public, max-age=2592000, immutable"
    # Injeta meta csrf-token + script automático em páginas HTML sem quebrar templates legados
    try:
        ct = response.content_type or ""
        if (
            ct.startswith("text/html")
            and response.status_code == 200
            and not response.direct_passthrough
        ):
            html = response.get_data(as_text=True)
            if "</head>" in html and "security_csrf.js" not in html:
                token = security.get_csrf_token()
                inject = (
                    f'\n    <meta name="csrf-token" content="{token}">'
                    f'\n    <script src="/static/js/security_csrf.js"></script>\n</head>'
                )
                html = html.replace("</head>", inject, 1)
                response.set_data(html)
    except Exception:
        pass
    return response

# Pega a URL do banco da variável de ambiente (Railway) ou usa o SQLite local como plano B
db_url = os.getenv("DATABASE_URL")

# Truque necessário: o SQLAlchemy exige "postgresql://" mas o Railway às vezes envia "postgres://"
if db_url and db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)

app.config["SQLALCHEMY_DATABASE_URI"] = db_url or "sqlite:///banco_local.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
    "pool_pre_ping": True,  # Testa a conexão antes de usar; se caiu, ele reconecta sozinho
    "pool_recycle": 1800,   # Renova as conexões a cada 30 minutos
}

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"

# --- MODELOS ---


class Municipio(db.Model):
    __tablename__ = "municipio"
    id = db.Column(db.Integer, primary_key=True)
    nome = db.Column(db.String(120), unique=True, nullable=False)
    uf = db.Column(db.String(2), default="PI", nullable=False)
    cnpj = db.Column(db.String(25), nullable=True)
    codigo_ibge = db.Column(db.String(15), nullable=True)
    endereco = db.Column(db.String(255), nullable=True)
    timbre_path = db.Column(db.String(255), default="static/timbre.jpg")
    logo_path = db.Column(db.String(255), default="static/logo.png")
    ativo = db.Column(db.Boolean, default=True)
    data_criacao = db.Column(db.DateTime, default=datetime.utcnow)


class Secretaria(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)
    municipio = db.relationship("Municipio", backref="secretarias", foreign_keys=[municipio_id])
    nome = db.Column(db.String(100), unique=True, nullable=False)
    sigla = db.Column(db.String(20), nullable=True)
    cnpj = db.Column(db.String(25), nullable=True)
    endereco = db.Column(db.String(255), nullable=True)
    telefone = db.Column(db.String(30), nullable=True)
    email = db.Column(db.String(120), nullable=True)
    secretario_nome = db.Column(db.String(150), nullable=True)
    secretario_cargo = db.Column(db.String(120), nullable=True)
    secretario_cpf = db.Column(db.String(30), nullable=True)
    secretario_portaria = db.Column(db.String(100), nullable=True)
    teto_comissionados = db.Column(db.Integer, default=0)
    teto_folha_mensal = db.Column(db.Float, default=0.0)
    ativa = db.Column(db.Boolean, default=True)

    usuarios = db.relationship("User", backref="secretaria", lazy=True)
    funcionarios = db.relationship("Funcionario", backref="secretaria", lazy=True)
    locais = db.relationship("LocalTrabalho", backref="secretaria", lazy=True)


class GestorSecretaria(db.Model):
    __tablename__ = "gestor_secretaria"

    id = db.Column(db.Integer, primary_key=True)
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=False, index=True)

    # Identificação Civil
    tratamento = db.Column(db.String(20), default="Sr.(a)")
    nome_completo = db.Column(db.String(160), nullable=False)
    cpf = db.Column(db.String(20), nullable=True)
    rg = db.Column(db.String(30), nullable=True)
    orgao_emissor_rg = db.Column(db.String(30), nullable=True)
    nacionalidade = db.Column(db.String(60), default="brasileiro(a)")
    estado_civil = db.Column(db.String(40), nullable=True)
    profissao_formacao = db.Column(db.String(120), nullable=True)
    endereco = db.Column(db.String(255), nullable=True)
    telefone = db.Column(db.String(30), nullable=True)
    email = db.Column(db.String(120), nullable=True)

    # Dados Oficiais de Nomeação
    cargo_oficial = db.Column(db.String(150), nullable=False)
    tipo_ato_nomeacao = db.Column(db.String(30), default="DECRETO")  # DECRETO, PORTARIA, ATO
    numero_ato_nomeacao = db.Column(db.String(120), nullable=True)
    data_nomeacao = db.Column(db.Date, nullable=True)
    data_posse = db.Column(db.Date, nullable=True)
    diario_oficial_ref = db.Column(db.String(150), nullable=True)
    anexo_ato_nome = db.Column(db.String(180), nullable=True)
    anexo_ato_mime = db.Column(db.String(80), nullable=True)
    anexo_ato_b64 = db.Column(db.Text, nullable=True)

    # Assinatura Digitalizada & Carimbo Institucional
    assinatura_b64 = db.Column(db.Text, nullable=True)
    usar_em_relatorios = db.Column(db.Boolean, default=True, nullable=False)
    usar_em_contratos = db.Column(db.Boolean, default=True, nullable=False)
    carimbo_linha1 = db.Column(db.String(180), nullable=True)
    carimbo_linha2 = db.Column(db.String(180), nullable=True)

    # Vigência / Histórico de Gestões
    ativo = db.Column(db.Boolean, default=True, nullable=False, index=True)
    data_exoneracao = db.Column(db.Date, nullable=True)
    ato_exoneracao = db.Column(db.String(120), nullable=True)
    criado_em = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    atualizado_em = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    atualizado_por_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)

    secretaria = db.relationship("Secretaria", backref=db.backref("gestores", lazy=True), foreign_keys=[secretaria_id])
    municipio = db.relationship("Municipio", foreign_keys=[municipio_id])


class ModeloContratoSecretaria(db.Model):
    __tablename__ = "modelo_contrato_secretaria"

    id = db.Column(db.Integer, primary_key=True)
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), unique=True, nullable=False, index=True)

    titulo = db.Column(db.String(220), nullable=True)
    ementa = db.Column(db.Text, nullable=True)
    preambulo = db.Column(db.Text, nullable=True)
    clausulas_json = db.Column(db.Text, nullable=True)
    extrato_texto = db.Column(db.Text, nullable=True)
    local_assinatura_cidade = db.Column(db.String(120), nullable=True)
    timbre_b64 = db.Column(db.Text, nullable=True)

    atualizado_em = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    atualizado_por_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)

    secretaria = db.relationship("Secretaria", backref=db.backref("modelo_contrato", uselist=False, lazy=True), foreign_keys=[secretaria_id])
    municipio = db.relationship("Municipio", foreign_keys=[municipio_id])


class Funcao(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nome = db.Column(db.String(100), nullable=False)
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=True, index=True)
    compartilhada = db.Column(db.Boolean, default=False)
    secretaria = db.relationship("Secretaria", backref=db.backref("funcoes", lazy=True), foreign_keys=[secretaria_id])


class LocalTrabalho(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nome = db.Column(db.String(100), nullable=False)
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=True)
    tipo_unidade = db.Column(db.String(40), default="UNIDADE")
    ativa = db.Column(db.Boolean, default=True)
    latitude = db.Column(db.Float, nullable=True)
    longitude = db.Column(db.Float, nullable=True)
    raio_permitido = db.Column(db.Integer, default=50)
    # Somente Educação: lista JSON dos anos ofertados pela escola (1º ao 9º Ano), ex: "[1,2,3,4,5]"
    anos_ofertados = db.Column(db.String(100), nullable=True)

    @property
    def anos_ofertados_lista(self):
        return educacao_indicadores_service.parse_anos_ofertados(self.anos_ofertados)

    @property
    def anos_ofertados_resumo(self):
        return educacao_indicadores_service.formatar_anos_resumo(self.anos_ofertados_lista)


class ProfessorLotacaoPedagogica(db.Model):
    """Vincula professores a uma ou mais escolas e aos anos escolares (1º ao 9º Ano) em que lecionam."""
    __tablename__ = "professor_lotacao_pedagogica"

    id = db.Column(db.Integer, primary_key=True)
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=False, index=True)
    funcionario_id = db.Column(db.Integer, db.ForeignKey("funcionario.id", ondelete="CASCADE"), nullable=False, index=True)
    local_trabalho_id = db.Column(db.Integer, db.ForeignKey("local_trabalho.id", ondelete="CASCADE"), nullable=False, index=True)
    ano_escolar = db.Column(db.Integer, nullable=False, index=True)  # 1 a 9 (1º ao 9º Ano)
    disciplina = db.Column(db.String(60), default="POLIVALENTE / GERAL")
    turno = db.Column(db.String(20), nullable=True)
    principal = db.Column(db.Boolean, default=False)
    ano_letivo = db.Column(db.Integer, default=lambda: datetime.now().year, index=True)
    ativo = db.Column(db.Boolean, default=True)
    criado_em = db.Column(db.DateTime, default=datetime.utcnow)
    atualizado_em = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    funcionario = db.relationship(
        "Funcionario",
        backref=db.backref("lotacoes_pedagogicas", lazy=True, cascade="all, delete-orphan"),
        foreign_keys=[funcionario_id],
    )
    local_trabalho = db.relationship("LocalTrabalho", foreign_keys=[local_trabalho_id])
    secretaria = db.relationship("Secretaria", foreign_keys=[secretaria_id])


class AvaliacaoEscolarCiclo(db.Model):
    """Ciclo / Prova de Avaliação da Rede Municipal (Diagnóstica, Bimestral, SAEB/SAEPI, IDEB)."""
    __tablename__ = "avaliacao_escolar_ciclo"

    id = db.Column(db.Integer, primary_key=True)
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=False, index=True)
    ano_letivo = db.Column(db.Integer, nullable=False, default=lambda: datetime.now().year, index=True)
    nome = db.Column(db.String(160), nullable=False)
    tipo_avaliacao = db.Column(db.String(40), default="BIMESTRAL")
    escala_tipo = db.Column(db.String(30), default="NOTA_0_10")  # NOTA_0_10 ou PERCENTUAL_0_100
    meta_rede = db.Column(db.Float, default=6.0)
    faixa_atencao = db.Column(db.Float, default=4.5)
    data_aplicacao = db.Column(db.Date, nullable=True)
    ativo = db.Column(db.Boolean, default=True)
    criado_em = db.Column(db.DateTime, default=datetime.utcnow)
    criado_por_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)

    secretaria = db.relationship("Secretaria", foreign_keys=[secretaria_id])


class IndicadorAvaliacaoEscolaAno(db.Model):
    """Índice / Nota obtida em um Ciclo de Avaliação para uma Escola × Ano Escolar (1º–9º) × Componente."""
    __tablename__ = "indicador_avaliacao_escola_ano"

    id = db.Column(db.Integer, primary_key=True)
    ciclo_id = db.Column(db.Integer, db.ForeignKey("avaliacao_escolar_ciclo.id", ondelete="CASCADE"), nullable=False, index=True)
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=False, index=True)
    local_trabalho_id = db.Column(db.Integer, db.ForeignKey("local_trabalho.id", ondelete="CASCADE"), nullable=False, index=True)
    ano_escolar = db.Column(db.Integer, nullable=False, index=True)  # 1 a 9
    componente = db.Column(db.String(40), default="GERAL", nullable=False)
    indice_valor = db.Column(db.Float, nullable=True)
    pct_proficiente = db.Column(db.Float, nullable=True)
    pct_abaixo_basico = db.Column(db.Float, nullable=True)
    alunos_previstos = db.Column(db.Integer, nullable=True)
    alunos_avaliados = db.Column(db.Integer, nullable=True)
    observacao_pedagogica = db.Column(db.Text, nullable=True)
    atualizado_em = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    atualizado_por_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)

    ciclo = db.relationship(
        "AvaliacaoEscolarCiclo",
        backref=db.backref("indicadores", lazy=True, cascade="all, delete-orphan"),
        foreign_keys=[ciclo_id],
    )
    local_trabalho = db.relationship("LocalTrabalho", foreign_keys=[local_trabalho_id])


class Padrinho(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nome = db.Column(db.String(150), unique=True, nullable=False)
    categoria = db.Column(db.String(50), default="LIDERANCA")  # VEREADOR, EX_VEREADOR, SECRETARIO, LIDERANCA_COMUNITARIA, GABINETE, TECNICO, OUTRO
    regiao_atuacao = db.Column(db.String(150), nullable=True)
    telefone = db.Column(db.String(30), nullable=True)
    meta_base = db.Column(db.Integer, default=0)
    observacoes = db.Column(db.Text, nullable=True)
    ativo = db.Column(db.Boolean, default=True)

    @property
    def indicados_count(self):
        return len(self.indicados)


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    nome_completo = db.Column(db.String(150), nullable=True)
    email = db.Column(db.String(120), nullable=True)
    password_hash = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    role = db.Column(
        db.String(40), default="rh_secretaria"
    )  # super_admin, prefeito, estrategia_eleitoral, auditor, secretario, rh_secretaria, chefe_unidade
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)
    municipio = db.relationship("Municipio", foreign_keys=[municipio_id])
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=True)
    local_trabalho_id = db.Column(db.Integer, db.ForeignKey("local_trabalho.id"), nullable=True)
    local_trabalho = db.relationship("LocalTrabalho", foreign_keys=[local_trabalho_id])
    ativo = db.Column(db.Boolean, default=True)
    tentativas_falhas = db.Column(db.Integer, default=0)
    bloqueado_ate = db.Column(db.DateTime, nullable=True)
    ultimo_login_em = db.Column(db.DateTime, nullable=True)
    ultimo_login_ip = db.Column(db.String(50), nullable=True)
    precisa_trocar_senha = db.Column(db.Boolean, default=False)
    termo_aceito = db.Column(db.Boolean, default=False)
    termo_aceito_em = db.Column(db.DateTime, nullable=True)
    pergunta_troca_senha_exibida = db.Column(db.Boolean, default=False)

    @property
    def is_active(self):
        return bool(True if self.ativo is None else self.ativo)

    @property
    def normalized_role(self):
        return security.normalize_role(self)

    @property
    def role_label(self):
        return security.get_role_label(self)

    @property
    def is_global_scope(self):
        return security.has_global_scope(self)

    def has_perm(self, perm):
        return security.has_permission(self, perm)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class LogAuditoria(db.Model):
    __tablename__ = 'log_auditoria' # Garante o nome correto no banco
    
    id = db.Column(db.Integer, primary_key=True)
    usuario_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    usuario = db.relationship("User", backref="logs")
    secretaria_id = db.Column(db.Integer, nullable=True)
    nivel = db.Column(db.String(20), default="INFO")
    
    # --- CAMPOS ORIGINAIS (MANTIDOS INTACTOS) ---
    acao = db.Column(db.String(255), nullable=False)
    alvo = db.Column(db.String(500), nullable=False)
    data_hora = db.Column(db.DateTime, default=datetime.utcnow)
    
    # --- NOVOS CAMPOS DE AUDITORIA MINUCIOSA ---
    tabela_afetada = db.Column(db.String(50), nullable=True)
    registro_id = db.Column(db.Integer, nullable=True)
    dados_antigos = db.Column(db.Text, nullable=True) # Guarda o JSON
    dados_novos = db.Column(db.Text, nullable=True) # Guarda o JSON
    ip_origem = db.Column(db.String(50), nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    rota_acessada = db.Column(db.String(255), nullable=True)


class HistoricoLotacao(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    funcionario_id = db.Column(
        db.Integer, db.ForeignKey("funcionario.id"), nullable=False
    )
    funcionario = db.relationship("Funcionario", backref="historico_movimentacao")
    antiga_secretaria = db.Column(db.String(100))
    antigo_local = db.Column(db.String(100))
    antiga_funcao = db.Column(db.String(100))
    data_mudanca = db.Column(db.DateTime, default=datetime.utcnow)
    quem_mudou_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    quem_mudou = db.relationship("User")


class Funcionario(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ativo = db.Column(db.Boolean, default=True)
    token_validacao = db.Column(
        db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4())
    )
    validado = db.Column(db.Boolean, default=False)
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)
    municipio = db.relationship("Municipio", foreign_keys=[municipio_id])
    secretaria_id = db.Column(
        db.Integer, db.ForeignKey("secretaria.id"), nullable=False
    )
    criado_por = db.Column(db.Integer, db.ForeignKey("user.id"))
    data_criacao = db.Column(db.DateTime, default=datetime.utcnow)
    foi_indicacao = db.Column(db.Boolean, default=False)
    padrinho_id = db.Column(db.Integer, db.ForeignKey("padrinho.id"), nullable=True)
    padrinho = db.relationship("Padrinho", backref="indicados")
    crianca_assistida = db.Column(db.String(150), nullable=True)

    nome = db.Column(db.String(150), nullable=False)
    num_vinculo = db.Column(db.String(50))
    cpf = db.Column(db.String(14))
    rg = db.Column(db.String(20))
    data_expedicao_rg = db.Column(db.Date)
    data_nasc = db.Column(db.Date)
    pis = db.Column(db.String(20))
    titulo_eleitor = db.Column(db.String(20))
    zona_eleitoral = db.Column(db.String(10))
    secao_eleitoral = db.Column(db.String(10))
    mae = db.Column(db.String(150))
    nacionalidade = db.Column(db.String(50))
    estado_civil = db.Column(db.String(50))
    telefone = db.Column(db.String(20))
    email = db.Column(db.String(100))
    endereco = db.Column(db.String(200))

    funcao_id = db.Column(db.Integer, db.ForeignKey("funcao.id"))
    funcao = db.relationship("Funcao", backref="funcionarios")
    local_trabalho_id = db.Column(db.Integer, db.ForeignKey("local_trabalho.id"))
    local_trabalho = db.relationship("LocalTrabalho", backref="funcionarios")
    foto_biometria = db.Column(db.Text, nullable=True)
    face_descriptor = db.Column(db.Text, nullable=True)
    face_descriptor_atualizado_em = db.Column(db.DateTime, nullable=True)
    foto_path = db.Column(db.String(255), nullable=True)

    lotacao = db.Column(db.String(100))
    tipo_vinculo = db.Column(db.String(50))
    classe = db.Column(db.String(50))
    contracheque = db.Column(db.String(50))
    remuneracao = db.Column(db.String(20))
    jornada_trabalho = db.Column(db.String(50))
    dt_inicio = db.Column(db.Date)
    dt_termino = db.Column(db.Date)
    banco = db.Column(db.String(50))
    agencia = db.Column(db.String(20))
    conta = db.Column(db.String(20))
    tipo_conta = db.Column(db.String(20))
    
    # --- NOVOS CAMPOS: DADOS PESSOAIS ---
    pai = db.Column(db.String(150), nullable=True)
    orgao_emissor_rg = db.Column(db.String(20), nullable=True)
    genero = db.Column(db.String(20), nullable=True)
    escolaridade = db.Column(db.String(100), nullable=True)
    especialidade = db.Column(db.String(150), nullable=True)

    # --- NOVOS CAMPOS: ENDEREÇO DESMEMBRADO ---
    cep = db.Column(db.String(10), nullable=True)
    bairro = db.Column(db.String(100), nullable=True)
    cidade = db.Column(db.String(100), default="Valença do Piauí")
    uf = db.Column(db.String(2), default="PI")

    # --- NOVOS CAMPOS: PROFISSIONAL E E-SOCIAL ---
    is_pcd = db.Column(db.Boolean, default=False)
    tipo_deficiencia = db.Column(db.String(100), nullable=True)
    qtd_dependentes = db.Column(db.Integer, default=0)
    ctps = db.Column(db.String(50), nullable=True)
    cnh = db.Column(db.String(20), nullable=True)

    # --- NOVOS CAMPOS: EMERGÊNCIA ---
    contato_emergencia_nome = db.Column(db.String(150), nullable=True)
    contato_emergencia_tel = db.Column(db.String(20), nullable=True)
    tipo_sanguineo = db.Column(db.String(5), nullable=True)

    # --- CAMPOS DE PERFORMANCE & FINANCEIRO (v2027) ---
    cpf_limpo = db.Column(db.String(11), index=True, nullable=True)
    remuneracao_valor = db.Column(db.Float, default=0.0)

    # --- FASE 4: FICHA PROFISSIONAL 2.0, FOTO 3X4 & EXERCICIO 2027 ---
    foto_3x4_b64 = db.Column(db.Text, nullable=True)
    numero_portaria = db.Column(db.String(80), nullable=True)
    data_portaria = db.Column(db.Date, nullable=True)
    zona_moradia = db.Column(db.String(20), default="URBANA")
    povoado_comunidade = db.Column(db.String(120), nullable=True)
    gratificacao_valor = db.Column(db.Float, default=0.0)
    ano_exercicio_atual = db.Column(db.Integer, default=2026)

    # --- GESTOOR SIGN: CONFIRMAÇÃO PRESENCIAL DE CELULAR ---
    telefone_confirmado_em = db.Column(db.DateTime, nullable=True)
    telefone_confirmado_por_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)


class DocumentoServidor(db.Model):
    __tablename__ = "documento_servidor"

    id = db.Column(db.Integer, primary_key=True)
    funcionario_id = db.Column(db.Integer, db.ForeignKey("funcionario.id"), nullable=False, index=True)
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=False, index=True)
    tipo_documento = db.Column(db.String(60), nullable=False)
    nome_arquivo = db.Column(db.String(200), nullable=False)
    mime_type = db.Column(db.String(100), nullable=False, default="application/pdf")
    tamanho_bytes = db.Column(db.Integer, default=0)
    sha256 = db.Column(db.String(64), nullable=True)
    conteudo_b64 = db.Column(db.Text, nullable=False)
    observacao = db.Column(db.String(255), nullable=True)
    validado = db.Column(db.Boolean, default=False)
    validado_por_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    validado_em = db.Column(db.DateTime, nullable=True)
    enviado_por_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    data_upload = db.Column(db.DateTime, default=datetime.utcnow)

    funcionario = db.relationship("Funcionario", backref=db.backref("documentos_ged", lazy=True, cascade="all, delete-orphan"))
    secretaria = db.relationship("Secretaria", foreign_keys=[secretaria_id])
    validado_por = db.relationship("User", foreign_keys=[validado_por_id])
    enviado_por = db.relationship("User", foreign_keys=[enviado_por_id])


class HistoricoVinculoExercicio(db.Model):
    __tablename__ = "historico_vinculo_exercicio"

    id = db.Column(db.Integer, primary_key=True)
    funcionario_id = db.Column(db.Integer, db.ForeignKey("funcionario.id"), nullable=False, index=True)
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=False, index=True)
    ano_exercicio = db.Column(db.Integer, nullable=False, index=True)
    funcao_nome = db.Column(db.String(120), nullable=True)
    local_trabalho_nome = db.Column(db.String(150), nullable=True)
    tipo_vinculo = db.Column(db.String(50), nullable=True)
    jornada_trabalho = db.Column(db.String(50), nullable=True)
    remuneracao = db.Column(db.String(50), nullable=True)
    remuneracao_valor = db.Column(db.Float, default=0.0)
    gratificacao_valor = db.Column(db.Float, default=0.0)
    dt_inicio = db.Column(db.Date, nullable=True)
    dt_termino = db.Column(db.Date, nullable=True)
    numero_portaria = db.Column(db.String(80), nullable=True)
    data_portaria = db.Column(db.Date, nullable=True)
    status = db.Column(db.String(30), default="ATIVO")  # ATIVO, ENCERRADO, RENOVADO, EXONERADO
    motivo_desligamento = db.Column(db.String(120), nullable=True)
    rescisao_id = db.Column(db.Integer, nullable=True)
    observacao = db.Column(db.String(255), nullable=True)
    observacao_restrita_rh = db.Column(db.Text, nullable=True)
    impedimento_recontratacao_ate = db.Column(db.Date, nullable=True)
    motivo_impedimento = db.Column(db.String(255), nullable=True)
    criado_por_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    data_registro = db.Column(db.DateTime, default=datetime.utcnow)

    funcionario = db.relationship("Funcionario", backref=db.backref("historico_exercicios", lazy=True, cascade="all, delete-orphan"))
    secretaria = db.relationship("Secretaria", foreign_keys=[secretaria_id])
    criado_por = db.relationship("User", foreign_keys=[criado_por_id])


class RegistroPonto(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    funcionario_id = db.Column(
        db.Integer, db.ForeignKey("funcionario.id"), nullable=False
    )
    funcionario = db.relationship("Funcionario", backref="registros_ponto")
    data_hora = db.Column(db.DateTime, default=datetime.now, nullable=False)
    tipo = db.Column(db.String(20), default="batida", nullable=False)
    latitude = db.Column(db.Float, nullable=True)
    longitude = db.Column(db.Float, nullable=True)
    precisao = db.Column(db.Float, nullable=True)
    foto_path = db.Column(db.String(255), nullable=True)
    origem_validacao = db.Column(db.String(40), default="FACIAL_CONFIRMADA", nullable=True)
    status_validacao = db.Column(db.String(30), default="VALIDADO", nullable=True)
    confianca_facial = db.Column(db.Float, nullable=True)
    hora_inicio_tentativa = db.Column(db.DateTime, nullable=True)
    hora_confirmacao = db.Column(db.DateTime, nullable=True)


class RescisaoHistorico(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=True)
    secretaria = db.relationship("Secretaria", foreign_keys=[secretaria_id])
    funcionario_id = db.Column(db.Integer, db.ForeignKey("funcionario.id"), nullable=True, index=True)
    ano_exercicio = db.Column(db.Integer, nullable=True, index=True)
    local_trabalho = db.Column(db.String(150), nullable=True)
    nome = db.Column(db.String(150), nullable=False)
    cpf = db.Column(db.String(14))
    rg = db.Column(db.String(20), nullable=True) # Nova coluna
    endereco = db.Column(db.String(200), nullable=True) # Nova coluna
    funcao = db.Column(db.String(100))
    num_contrato = db.Column(db.String(50), nullable=True) # Nova coluna
    motivo_desligamento = db.Column(db.String(120), nullable=True)
    observacao_restrita_rh = db.Column(db.Text, nullable=True)
    impedimento_recontratacao_ate = db.Column(db.Date, nullable=True)
    data_inicio = db.Column(db.Date)
    data_saida = db.Column(db.Date)
    data_geracao = db.Column(db.DateTime, default=datetime.utcnow)


class CertidaoTempoServico(db.Model):
    __tablename__ = "certidao_tempo_servico"

    id = db.Column(db.Integer, primary_key=True)
    codigo_validacao = db.Column(db.String(40), unique=True, nullable=False, index=True)
    numero_certidao = db.Column(db.String(30), nullable=False, index=True)
    funcionario_id = db.Column(db.Integer, db.ForeignKey("funcionario.id"), nullable=False, index=True)
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=False, index=True)
    nome_servidor = db.Column(db.String(150), nullable=False)
    cpf = db.Column(db.String(20), nullable=True)
    rg = db.Column(db.String(30), nullable=True)
    ano_filtro = db.Column(db.Integer, nullable=True)
    total_dias = db.Column(db.Integer, default=0, nullable=False)
    tempo_extenso = db.Column(db.String(120), nullable=False)
    periodos_json = db.Column(db.Text, nullable=False)
    finalidade = db.Column(db.String(150), nullable=True)
    observacao = db.Column(db.Text, nullable=True)
    hash_sha256 = db.Column(db.String(64), nullable=False)
    emitido_por_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    emitido_em = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    funcionario = db.relationship("Funcionario", foreign_keys=[funcionario_id])
    secretaria = db.relationship("Secretaria", foreign_keys=[secretaria_id])
    emitido_por = db.relationship("User", foreign_keys=[emitido_por_id])


class ContratoGerado(db.Model):
    __tablename__ = "contrato_gerado"
    id = db.Column(db.Integer, primary_key=True)
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)
    municipio = db.relationship("Municipio", foreign_keys=[municipio_id])
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=True)
    secretaria = db.relationship("Secretaria", foreign_keys=[secretaria_id])
    num_contrato = db.Column(db.String(50), nullable=False)
    ano_exercicio = db.Column(db.Integer, nullable=False)
    funcionario_id = db.Column(db.Integer, db.ForeignKey("funcionario.id"), nullable=True)
    funcionario = db.relationship("Funcionario", backref="contratos_gerados")

    # Versionamento & Ciclo Gestoor Sign
    versao = db.Column(db.Integer, default=1, nullable=False)
    contrato_origem_id = db.Column(db.Integer, db.ForeignKey("contrato_gerado.id"), nullable=True)
    versao_anterior_id = db.Column(db.Integer, db.ForeignKey("contrato_gerado.id"), nullable=True)
    tipo_contrato = db.Column(db.String(50), default="TEMPORARIO")
    status_assinatura = db.Column(db.String(40), default="AGUARDANDO_ASSINATURA", index=True)
    modalidade_assinatura = db.Column(db.String(60), nullable=True)
    data_assinatura_eletronica = db.Column(db.DateTime, nullable=True)
    codigo_validacao = db.Column(db.String(40), unique=True, nullable=True, index=True)
    hash_documento_sha256 = db.Column(db.String(64), nullable=True)
    cancelado_em = db.Column(db.DateTime, nullable=True)
    cancelado_por_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    motivo_cancelamento = db.Column(db.Text, nullable=True)

    # Contratado (Snapshot dos dados do Servidor)
    contratado_nome = db.Column(db.String(150), nullable=False)
    contratado_cpf = db.Column(db.String(14))
    contratado_rg = db.Column(db.String(20))
    contratado_nacionalidade = db.Column(db.String(50), default="brasileiro(a)")
    contratado_naturalidade = db.Column(db.String(50), default="piauiense")
    contratado_estado_civil = db.Column(db.String(50))
    contratado_endereco = db.Column(db.String(200))
    contratado_cidade = db.Column(db.String(100), default="Valença do Piauí")

    # Contrato
    funcao_nome = db.Column(db.String(100))
    remuneracao = db.Column(db.String(50))
    remuneracao_extenso = db.Column(db.String(200))
    jornada_trabalho = db.Column(db.String(100))
    dt_inicio = db.Column(db.Date)
    dt_termino = db.Column(db.Date)
    dt_assinatura = db.Column(db.Date)

    # Contratante (Representante Oficial — preenchido dinamicamente pela Secretaria)
    representante_nome = db.Column(db.String(150), default="")
    representante_cargo = db.Column(db.String(100), default="")
    representante_rg_cpf = db.Column(db.String(50), default="")
    representante_endereco = db.Column(db.String(200), default="")

    # Audit Metadados
    data_geracao = db.Column(db.DateTime, default=datetime.utcnow)
    quem_gerou_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    quem_gerou = db.relationship("User", foreign_keys=[quem_gerou_id])

    # Rastreamento de Edição
    editado = db.Column(db.Boolean, default=False)
    motivo_edicao = db.Column(db.Text, nullable=True)
    data_edicao = db.Column(db.DateTime, nullable=True)
    quem_editou_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    quem_editou = db.relationship("User", foreign_keys=[quem_editou_id])

    # Snapshot imutável do modelo de contrato da Secretaria vigente na emissão
    modelo_snapshot_json = db.Column(db.Text, nullable=True)


# --- MODELOS DO MÓDULO INDEPENDENTE DE ORGANOGRAMA ---

class OrganogramaExercicio(db.Model):
    __tablename__ = "organograma_exercicio"
    id = db.Column(db.Integer, primary_key=True)
    ano = db.Column(db.Integer, nullable=False, default=lambda: datetime.now().year)
    titulo = db.Column(db.String(150), nullable=False)
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=True)
    secretaria = db.relationship("Secretaria", backref="organogramas")
    ativo = db.Column(db.Boolean, default=True)
    data_criacao = db.Column(db.DateTime, default=datetime.utcnow)
    criado_por_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    criado_por = db.relationship("User")
    nodes = db.relationship("OrganogramaNode", backref="exercicio", lazy=True, cascade="all, delete-orphan")
    historico = db.relationship("OrganogramaHistorico", backref="exercicio", lazy=True, cascade="all, delete-orphan")


class OrganogramaNode(db.Model):
    __tablename__ = "organograma_node"
    id = db.Column(db.Integer, primary_key=True)
    exercicio_id = db.Column(db.Integer, db.ForeignKey("organograma_exercicio.id"), nullable=False)
    parent_id = db.Column(db.Integer, db.ForeignKey("organograma_node.id"), nullable=True)
    tipo = db.Column(db.String(50), default="UNIDADE") # UNIDADE, CARGO_CHEFIA, CARGO_OPERACIONAL, ASSESSORIA
    titulo = db.Column(db.String(150), nullable=False)
    sigla = db.Column(db.String(50), nullable=True)
    nivel_hierarquico = db.Column(db.Integer, default=1)
    tipo_vinculo_requerido = db.Column(db.String(50), default="QUALQUER") # COMISSIONADO, EFETIVO, FUNÇÃO GRATIFICADA, QUALQUER
    vagas_totais = db.Column(db.Integer, default=1)
    ordem = db.Column(db.Integer, default=0)
    
    # Auto-relacionamento hierárquico (Pai -> Filhos)
    children = db.relationship("OrganogramaNode", backref=db.backref("parent", remote_side=[id]), cascade="all, delete-orphan")
    servidores = db.relationship("OrganogramaServidor", backref="node", lazy=True, cascade="all, delete-orphan")


class OrganogramaServidor(db.Model):
    __tablename__ = "organograma_servidor"
    id = db.Column(db.Integer, primary_key=True)
    node_id = db.Column(db.Integer, db.ForeignKey("organograma_node.id"), nullable=False)
    nome_servidor = db.Column(db.String(150), nullable=False)
    cpf = db.Column(db.String(14), nullable=True)
    matricula_vinculo = db.Column(db.String(50), nullable=True)
    tipo_vinculo = db.Column(db.String(50), default="COMISSIONADO") # COMISSIONADO, EFETIVO, CONTRATADO, FUNÇÃO GRATIFICADA
    foto_url = db.Column(db.Text, nullable=True)
    
    # Atos Administrativos Obrigatórios
    portaria_nomeacao = db.Column(db.String(100), nullable=True)
    data_nomeacao = db.Column(db.Date, nullable=True)
    data_inicio = db.Column(db.Date, nullable=True)
    
    portaria_exoneracao = db.Column(db.String(100), nullable=True)
    data_exoneracao = db.Column(db.Date, nullable=True)
    motivo_exoneracao = db.Column(db.String(200), nullable=True)
    
    remuneracao_estimada = db.Column(db.Float, default=0.0)
    ativo = db.Column(db.Boolean, default=True)
    data_registro = db.Column(db.DateTime, default=datetime.utcnow)


class OrganogramaHistorico(db.Model):
    __tablename__ = "organograma_historico"
    id = db.Column(db.Integer, primary_key=True)
    exercicio_id = db.Column(db.Integer, db.ForeignKey("organograma_exercicio.id"), nullable=False)
    node_id = db.Column(db.Integer, db.ForeignKey("organograma_node.id"), nullable=True)
    servidor_id = db.Column(db.Integer, db.ForeignKey("organograma_servidor.id"), nullable=True)
    tipo_evento = db.Column(db.String(50), nullable=False) # CRIACAO_EXERCICIO, ADICAO_NO, NOMEACAO, EXONERACAO, SUBSTITUICAO, EDICAO_NO, REMOCAO_NO
    descricao = db.Column(db.Text, nullable=False)
    portaria_referencia = db.Column(db.String(100), nullable=True)
    usuario_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    usuario_nome = db.Column(db.String(100), nullable=True)
    data_hora = db.Column(db.DateTime, default=datetime.utcnow)
    dados_json = db.Column(db.Text, nullable=True)


class JustificativaFalta(db.Model):
    __tablename__ = "justificativas_falta"

    id = db.Column(db.Integer, primary_key=True)
    protocolo = db.Column(db.String(50), unique=True, nullable=False)
    funcionario_id = db.Column(db.Integer, db.ForeignKey("funcionario.id"), nullable=False)
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=False)

    data_solicitacao = db.Column(db.DateTime, default=datetime.utcnow)
    data_inicio_afastamento = db.Column(db.Date, nullable=True)
    dias_solicitados = db.Column(db.Integer, default=1)

    motivo_ausencia = db.Column(db.Text, nullable=False)
    caminho_anexo = db.Column(db.String(255), nullable=True)
    anexo_base64 = db.Column(db.Text, nullable=True)
    extensao_anexo = db.Column(db.String(10), nullable=True)

    crm_medico_ocr = db.Column(db.String(50), nullable=True)
    cid_ocr = db.Column(db.String(20), nullable=True)
    dias_atestado_ocr = db.Column(db.Integer, nullable=True)

    status = db.Column(db.String(20), default="PENDENTE") # PENDENTE, APROVADO, REJEITADO
    dias_liberados_municipio = db.Column(db.Integer, default=0)
    motivo_rejeicao = db.Column(db.Text, nullable=True)
    observacao_rh = db.Column(db.Text, nullable=True)

    analisado_por_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    data_analise = db.Column(db.DateTime, nullable=True)

    funcionario = db.relationship("Funcionario", backref=db.backref("justificativas", lazy=True))
    analisado_por_user = db.relationship("User", backref=db.backref("justificativas_analisadas", lazy=True))


class LocalVotacao(db.Model):
    __tablename__ = "local_votacao"

    id = db.Column(db.Integer, primary_key=True)
    nome = db.Column(db.String(150), nullable=False)
    zona_eleitoral = db.Column(db.String(20), nullable=False, default="018")
    secoes = db.Column(db.Text, nullable=False)  # Ex: "0012, 0013, 0014, 0015"
    bairro = db.Column(db.String(100), nullable=True)
    endereco = db.Column(db.String(200), nullable=True)
    cidade = db.Column(db.String(100), default="Valença do Piauí")
    uf = db.Column(db.String(2), default="PI")
    latitude = db.Column(db.Float, nullable=True)
    longitude = db.Column(db.Float, nullable=True)
    tipo_zona = db.Column(db.String(20), default="URBANA")  # URBANA, RURAL
    meta_cobertura = db.Column(db.Integer, default=0)
    observacoes = db.Column(db.Text, nullable=True)
    data_criacao = db.Column(db.DateTime, default=datetime.utcnow)

    def get_secoes_list(self):
        if not self.secoes:
            return []
        raw_items = re.split(r'[,;\s]+', str(self.secoes))
        return [item.strip() for item in raw_items if item.strip()]

    def get_secoes_normalized(self):
        result = set()
        for item in self.get_secoes_list():
            norm = normalizar_numero_eleitoral(item)
            if norm:
                result.add(norm)
        return result


class BackupHistorico(db.Model):
    __tablename__ = "backup_historico"

    id = db.Column(db.Integer, primary_key=True)
    nome_arquivo = db.Column(db.String(255), nullable=False)
    tipo = db.Column(db.String(30), default="MANUAL")  # MANUAL, PRE_RESTORE, RESTAURACAO
    status = db.Column(db.String(30), default="CONCLUIDO")
    tamanho_bytes = db.Column(db.BigInteger, default=0)
    sha256 = db.Column(db.String(64), nullable=True)
    total_tabelas = db.Column(db.Integer, default=0)
    total_registros = db.Column(db.Integer, default=0)
    total_arquivos = db.Column(db.Integer, default=0)
    origem_banco = db.Column(db.String(50), nullable=True)
    observacao = db.Column(db.Text, nullable=True)
    criado_por_id = db.Column(db.Integer, nullable=True)
    criado_por_nome = db.Column(db.String(100), nullable=True)
    ip_origem = db.Column(db.String(50), nullable=True)
    data_hora = db.Column(db.DateTime, default=datetime.utcnow)


# --- MODELOS DO MÓDULO GESTOOR SIGN (ASSINATURA PRESENCIAL POR SMS) ---


class ConfiguracaoGestoorSign(db.Model):
    __tablename__ = "configuracao_gestoor_sign"

    id = db.Column(db.Integer, primary_key=True)
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), unique=True, nullable=False, index=True)
    municipio = db.relationship("Municipio", backref=db.backref("config_gestoor_sign", uselist=False))

    # Governança Jurídica Municipal (Lei nº 14.063/2020)
    modalidade_minima_padrao = db.Column(db.String(30), default="SIMPLES", nullable=False)
    regras_modalidade_json = db.Column(db.Text, nullable=True)
    ato_normativo_referencia = db.Column(db.String(255), nullable=True)
    validacao_juridica_status = db.Column(db.String(30), default="PENDENTE")  # PENDENTE, APROVADO_JURIDICO
    validacao_juridica_obs = db.Column(db.Text, nullable=True)

    # Parâmetros de Segurança OTP SMS
    otp_tamanho = db.Column(db.Integer, default=6)
    otp_expiracao_segundos = db.Column(db.Integer, default=300)
    otp_max_tentativas = db.Column(db.Integer, default=3)
    otp_max_reenvios = db.Column(db.Integer, default=3)
    otp_cooldown_reenvio_segundos = db.Column(db.Integer, default=60)
    bloqueio_minutos = db.Column(db.Integer, default=30)

    # Provedor SMS (Comtele Painel Novo V4 padrão) & Integração GED
    sms_provider = db.Column(db.String(30), default="comtele")
    sms_remetente = db.Column(db.String(40), default="GESTOOR360")
    comtele_panel_mode = db.Column(db.String(20), default="novo")  # novo (x-api-key) | antigo (auth-key)
    comtele_route_id = db.Column(db.Integer, default=17)
    comtele_api_key_enc = db.Column(db.Text, nullable=True)  # Cifrada em AES-256-GCM
    arquivar_ged_automatico = db.Column(db.Boolean, default=True)

    # Assinaturas Fixas do Contrato (Secretaria + 2 Testemunhas — persistidas em PNG Base64 no DB)
    assinatura_secretaria_b64 = db.Column(db.Text, nullable=True)
    testemunha1_nome = db.Column(db.String(150), nullable=True)
    testemunha1_cpf = db.Column(db.String(20), nullable=True)
    testemunha1_assinatura_b64 = db.Column(db.Text, nullable=True)
    testemunha2_nome = db.Column(db.String(150), nullable=True)
    testemunha2_cpf = db.Column(db.String(20), nullable=True)
    testemunha2_assinatura_b64 = db.Column(db.Text, nullable=True)

    atualizado_em = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    atualizado_por_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)


class AssinaturaContrato(db.Model):
    __tablename__ = "assinatura_contrato"

    id = db.Column(db.Integer, primary_key=True)
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=True, index=True)
    contrato_id = db.Column(db.Integer, db.ForeignKey("contrato_gerado.id"), nullable=False, index=True)
    contrato_versao = db.Column(db.Integer, default=1, nullable=False)
    funcionario_id = db.Column(db.Integer, db.ForeignKey("funcionario.id"), nullable=True, index=True)

    status = db.Column(db.String(40), default="INICIADA", nullable=False, index=True)
    modalidade_juridica = db.Column(db.String(60), default="ASSINATURA_ELETRONICA_SIMPLES", nullable=False)

    # Dados do Servidor (LGPD: mascarados + hash/cifragem em repouso)
    servidor_nome = db.Column(db.String(150), nullable=False)
    servidor_cpf_mascarado = db.Column(db.String(20), nullable=False)
    servidor_cpf_hash = db.Column(db.String(64), nullable=True)
    telefone_mascarado = db.Column(db.String(30), nullable=False)
    telefone_e164_hash = db.Column(db.String(64), nullable=True)
    telefone_e164_enc = db.Column(db.Text, nullable=True)

    # Técnico do RH Condutor
    tecnico_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    tecnico_nome = db.Column(db.String(150), nullable=False)
    tecnico_username = db.Column(db.String(60), nullable=False)
    presenca_confirmada_em = db.Column(db.DateTime, nullable=True)
    contrato_conferido_em = db.Column(db.DateTime, nullable=True)

    # Autenticação SMS
    sms_enviado_em = db.Column(db.DateTime, nullable=True)
    sms_validado_em = db.Column(db.DateTime, nullable=True)
    sms_provider_utilizado = db.Column(db.String(30), nullable=True)
    sms_provider_message_id = db.Column(db.String(120), nullable=True)
    bloqueado_ate = db.Column(db.DateTime, nullable=True)

    # Manifestação Expressa de Vontade (Etapa 5 — Servidor)
    termo_manifestacao_texto = db.Column(db.Text, nullable=False)
    manifestacao_confirmada = db.Column(db.Boolean, default=False)
    manifestacao_confirmada_em = db.Column(db.DateTime, nullable=True)
    metodo_confirmacao_servidor = db.Column(db.String(80), nullable=True)

    # Selo Criptográfico & Integridade
    codigo_validacao = db.Column(db.String(40), unique=True, nullable=True, index=True)
    local_assinatura_json = db.Column(db.Text, nullable=True)
    hash_contrato_base_sha256 = db.Column(db.String(64), nullable=True)
    hash_documento_final_sha256 = db.Column(db.String(64), nullable=True)
    hash_evidencias_sha256 = db.Column(db.String(64), nullable=True)
    assinado_em = db.Column(db.DateTime, nullable=True)

    # Metadados Técnicos da Sessão
    ip_origem = db.Column(db.String(50), nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    session_fingerprint = db.Column(db.String(64), nullable=True)
    timezone_referencia = db.Column(db.String(40), default="America/Sao_Paulo")
    criado_em = db.Column(db.DateTime, default=datetime.utcnow)

    contrato = db.relationship("ContratoGerado", backref=db.backref("assinaturas", lazy=True))
    funcionario = db.relationship("Funcionario", foreign_keys=[funcionario_id])
    tecnico = db.relationship("User", foreign_keys=[tecnico_id])
    secretaria = db.relationship("Secretaria", foreign_keys=[secretaria_id])
    municipio = db.relationship("Municipio", foreign_keys=[municipio_id])
    otps = db.relationship("AssinaturaSmsOtp", backref="assinatura", lazy=True)
    eventos = db.relationship("AssinaturaEvento", backref="assinatura", lazy=True, order_by="AssinaturaEvento.id.asc()")
    arquivos = db.relationship("AssinaturaDocumentoArquivo", backref="assinatura", lazy=True)


class AssinaturaSmsOtp(db.Model):
    __tablename__ = "assinatura_sms_otp"

    id = db.Column(db.Integer, primary_key=True)
    assinatura_id = db.Column(db.Integer, db.ForeignKey("assinatura_contrato.id"), nullable=False, index=True)
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)

    # NUNCA armazena o código em texto puro — apenas salt + HMAC-SHA256
    codigo_salt = db.Column(db.String(64), nullable=False)
    codigo_hash = db.Column(db.String(64), nullable=False)

    telefone_mascarado = db.Column(db.String(30), nullable=False)
    telefone_hash = db.Column(db.String(64), nullable=True)
    enviado_em = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    expira_em = db.Column(db.DateTime, nullable=False)
    tentativas_realizadas = db.Column(db.Integer, default=0, nullable=False)
    max_tentativas = db.Column(db.Integer, default=3, nullable=False)
    usado = db.Column(db.Boolean, default=False, nullable=False)
    usado_em = db.Column(db.DateTime, nullable=True)
    invalidado = db.Column(db.Boolean, default=False, nullable=False)
    motivo_invalidacao = db.Column(db.String(100), nullable=True)

    provider_name = db.Column(db.String(30), nullable=True)
    provider_message_id = db.Column(db.String(120), nullable=True)
    provider_status = db.Column(db.String(40), nullable=True)
    solicitado_por_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    ip_origem = db.Column(db.String(50), nullable=True)


class AssinaturaEvento(db.Model):
    __tablename__ = "assinatura_evento"

    id = db.Column(db.Integer, primary_key=True)
    assinatura_id = db.Column(db.Integer, db.ForeignKey("assinatura_contrato.id"), nullable=False, index=True)
    contrato_id = db.Column(db.Integer, db.ForeignKey("contrato_gerado.id"), nullable=False, index=True)
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)

    tipo_evento = db.Column(db.String(50), nullable=False)
    descricao = db.Column(db.String(500), nullable=False)
    ator_tipo = db.Column(db.String(30), default="TECNICO_RH", nullable=False)  # TECNICO_RH, SERVIDOR, SISTEMA
    usuario_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    ip_origem = db.Column(db.String(50), nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    detalhes_json = db.Column(db.Text, nullable=True)
    data_hora = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    hash_evento_anterior = db.Column(db.String(64), nullable=False)
    hash_evento_atual = db.Column(db.String(64), nullable=False)


class AssinaturaDocumentoArquivo(db.Model):
    __tablename__ = "assinatura_documento_arquivo"

    id = db.Column(db.Integer, primary_key=True)
    assinatura_id = db.Column(db.Integer, db.ForeignKey("assinatura_contrato.id"), nullable=False, index=True)
    contrato_id = db.Column(db.Integer, db.ForeignKey("contrato_gerado.id"), nullable=False, index=True)
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)

    tipo_arquivo = db.Column(db.String(40), nullable=False)  # CONTRATO_BASE_PDF, CONTRATO_ASSINADO_PDF, RELATORIO_EVIDENCIAS_PDF
    nome_arquivo = db.Column(db.String(220), nullable=False)
    mime_type = db.Column(db.String(80), default="application/pdf", nullable=False)
    tamanho_bytes = db.Column(db.Integer, default=0, nullable=False)
    sha256 = db.Column(db.String(64), nullable=False, index=True)
    conteudo_b64 = db.Column(db.Text, nullable=False)
    criado_em = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


# --- PROTEÇÃO DE IMUTABILIDADE DOS REGISTROS DE ASSINATURA (SEÇÃO 6) ---


@event.listens_for(AssinaturaContrato, "before_update")
def _proteger_assinatura_selada(mapper, connection, target):
    state = db.inspect(target)
    hist_status = state.attrs.status.history
    status_anterior = hist_status.deleted[0] if hist_status.deleted else target.status
    if status_anterior == gestoor_sign_service.SESSAO_ASSINADA:
        raise ValueError("VIOLAÇÃO DE INTEGRIDADE: Registro de assinatura eletrônica selada é imutável.")


@event.listens_for(AssinaturaContrato, "before_delete")
def _bloquear_exclusao_assinatura(mapper, connection, target):
    raise ValueError("VIOLAÇÃO DE INTEGRIDADE: Registros de assinatura eletrônica não podem ser excluídos.")


@event.listens_for(AssinaturaEvento, "before_update")
@event.listens_for(AssinaturaEvento, "before_delete")
def _proteger_trilha_eventos(mapper, connection, target):
    raise ValueError("VIOLAÇÃO DE INTEGRIDADE: A trilha de eventos do Gestoor Sign é append-only e imutável.")


@event.listens_for(AssinaturaDocumentoArquivo, "before_update")
@event.listens_for(AssinaturaDocumentoArquivo, "before_delete")
def _proteger_arquivos_selados(mapper, connection, target):
    raise ValueError("VIOLAÇÃO DE INTEGRIDADE: PDFs selados do Gestoor Sign não podem ser alterados ou excluídos.")


# ==============================================================================
# MODELOS — APP DO SERVIDOR PWA (SERVIDOR 360)
# ==============================================================================


class ServidorContaApp(db.Model):
    __tablename__ = "servidor_conta_app"

    id = db.Column(db.Integer, primary_key=True)
    funcionario_id = db.Column(
        db.Integer, db.ForeignKey("funcionario.id"), unique=True, nullable=False, index=True
    )
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)

    senha_hash = db.Column(db.String(255), nullable=False)
    ativo = db.Column(db.Boolean, default=True, nullable=False)
    primeiro_acesso_concluido = db.Column(db.Boolean, default=False, nullable=False)
    primeiro_acesso_em = db.Column(db.DateTime, nullable=True)

    facial_verificado = db.Column(db.Boolean, default=False, nullable=False)
    facial_score = db.Column(db.Float, nullable=True)
    facial_distancia = db.Column(db.Float, nullable=True)
    facial_fonte_referencia = db.Column(db.String(30), nullable=True)  # foto_3x4 | foto_biometria
    facial_selfie_b64 = db.Column(db.Text, nullable=True)

    termo_lgpd_aceito_em = db.Column(db.DateTime, nullable=True)
    ultimo_login_em = db.Column(db.DateTime, nullable=True)
    ultimo_login_ip = db.Column(db.String(64), nullable=True)
    ultimo_user_agent = db.Column(db.String(255), nullable=True)
    tentativas_falhas = db.Column(db.Integer, default=0, nullable=False)
    bloqueado_ate = db.Column(db.DateTime, nullable=True)
    criado_em = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    atualizado_em = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    funcionario = db.relationship(
        "Funcionario",
        backref=db.backref("conta_app", uselist=False, lazy=True, cascade="all, delete-orphan"),
    )
    municipio = db.relationship("Municipio", foreign_keys=[municipio_id])

    def set_password(self, password: str) -> None:
        self.senha_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.senha_hash, password)


class SolicitacaoAlteracaoCadastral(db.Model):
    __tablename__ = "solicitacao_alteracao_cadastral"

    id = db.Column(db.Integer, primary_key=True)
    protocolo = db.Column(db.String(32), unique=True, nullable=False, index=True)
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=False, index=True)
    funcionario_id = db.Column(db.Integer, db.ForeignKey("funcionario.id"), nullable=False, index=True)

    categoria = db.Column(db.String(40), nullable=False)  # CONTATO, ENDERECO, PESSOAL, BANCARIO, OUTROS
    dados_anteriores_json = db.Column(db.Text, nullable=True)
    dados_solicitados_json = db.Column(db.Text, nullable=True)
    justificativa = db.Column(db.Text, nullable=False)

    anexo_nome = db.Column(db.String(180), nullable=True)
    anexo_mime = db.Column(db.String(80), nullable=True)
    anexo_b64 = db.Column(db.Text, nullable=True)

    status = db.Column(db.String(20), default="PENDENTE", nullable=False, index=True)  # PENDENTE, APROVADO, RECUSADO
    motivo_recusa = db.Column(db.Text, nullable=True)
    analisado_por_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    data_solicitacao = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    data_analise = db.Column(db.DateTime, nullable=True)

    municipio = db.relationship("Municipio", foreign_keys=[municipio_id])
    secretaria = db.relationship("Secretaria", foreign_keys=[secretaria_id])
    funcionario = db.relationship(
        "Funcionario",
        backref=db.backref("solicitacoes_alteracao", lazy=True, cascade="all, delete-orphan"),
    )
    analisado_por = db.relationship("User", foreign_keys=[analisado_por_id])


class PwaVapidConfig(db.Model):
    __tablename__ = "pwa_vapid_config"

    id = db.Column(db.Integer, primary_key=True)
    public_key = db.Column(db.String(255), nullable=False)
    private_key_enc = db.Column(db.Text, nullable=False)
    subject = db.Column(db.String(180), default="mailto:suporte@gestoor360.com.br", nullable=False)
    criado_em = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


class ServidorPushSubscription(db.Model):
    __tablename__ = "servidor_push_subscription"

    id = db.Column(db.Integer, primary_key=True)
    funcionario_id = db.Column(db.Integer, db.ForeignKey("funcionario.id"), nullable=False, index=True)
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)
    endpoint = db.Column(db.Text, unique=True, nullable=False)
    p256dh = db.Column(db.String(255), nullable=False)
    auth = db.Column(db.String(255), nullable=False)
    dispositivo = db.Column(db.String(120), nullable=True)
    ativo = db.Column(db.Boolean, default=True, nullable=False)
    criado_em = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    ultimo_envio_em = db.Column(db.DateTime, nullable=True)

    funcionario = db.relationship(
        "Funcionario",
        backref=db.backref("push_subscriptions", lazy=True, cascade="all, delete-orphan"),
    )


class NotificacaoServidor(db.Model):
    __tablename__ = "notificacao_servidor"

    id = db.Column(db.Integer, primary_key=True)
    funcionario_id = db.Column(db.Integer, db.ForeignKey("funcionario.id"), nullable=False, index=True)
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)
    secretaria_id = db.Column(db.Integer, db.ForeignKey("secretaria.id"), nullable=True, index=True)
    tipo = db.Column(db.String(40), default="SISTEMA", nullable=False)  # PONTO_JUSTIFICATIVA, ALTERACAO_CADASTRAL, COMUNICADO, SISTEMA
    titulo = db.Column(db.String(140), nullable=False)
    mensagem = db.Column(db.Text, nullable=False)
    url_destino = db.Column(db.String(255), default="/app-servidor/inicio")
    lida = db.Column(db.Boolean, default=False, nullable=False, index=True)
    lida_em = db.Column(db.DateTime, nullable=True)
    criado_por_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    push_enviado = db.Column(db.Boolean, default=False, nullable=False)
    criado_em = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    funcionario = db.relationship(
        "Funcionario",
        backref=db.backref("notificacoes_app", lazy=True, cascade="all, delete-orphan"),
    )


class ServidorPasskey(db.Model):
    __tablename__ = "servidor_passkey"

    id = db.Column(db.Integer, primary_key=True)
    funcionario_id = db.Column(db.Integer, db.ForeignKey("funcionario.id"), nullable=False, index=True)
    municipio_id = db.Column(db.Integer, db.ForeignKey("municipio.id"), nullable=True, index=True)
    credential_id = db.Column(db.String(255), unique=True, nullable=False, index=True)
    public_key_b64 = db.Column(db.Text, nullable=False)
    sign_count = db.Column(db.Integer, default=0, nullable=False)
    aaguid = db.Column(db.String(64), nullable=True)
    dispositivo = db.Column(db.String(120), nullable=True)
    ativo = db.Column(db.Boolean, default=True, nullable=False)
    criado_em = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    ultimo_uso_em = db.Column(db.DateTime, nullable=True)

    funcionario = db.relationship(
        "Funcionario",
        backref=db.backref("passkeys_app", lazy=True, cascade="all, delete-orphan"),
    )


def normalizar_numero_eleitoral(val):
    if not val:
        return ""
    digits = re.sub(r'\D', '', str(val))
    if not digits:
        return ""
    return digits.lstrip('0') or "0"


def gerar_proximo_numero_contrato(ano=None, secretaria_id=None):
    if not ano:
        ano = datetime.now().year
    try:
        q = ContratoGerado.query.filter_by(ano_exercicio=int(ano))
        sigla = ""
        if secretaria_id:
            q = q.filter_by(secretaria_id=int(secretaria_id))
            sec = db.session.get(Secretaria, int(secretaria_id))
            if sec and sec.sigla:
                sigla = f"-{sec.sigla.strip().upper()}"
        contratos = q.all()
        max_num = 0
        for c in contratos:
            if c.num_contrato and '/' in c.num_contrato:
                try:
                    num_part = int(c.num_contrato.split('/')[0])
                    if num_part > max_num:
                        max_num = num_part
                except ValueError:
                    pass
        proximo = max_num + 1
        return f"{proximo:02d}/{ano}{sigla}"
    except Exception:
        return f"01/{ano}"


def converter_valor_extenso(valor_str):
    if not valor_str:
        return ""
    try:
        v_clean = str(valor_str).replace("R$", "").replace(".", "").replace(",", ".").strip()
        v_float = float(v_clean)
        inteiro = int(v_float)
        centavos = round((v_float - inteiro) * 100)
        
        unidades = ["", "um", "dois", "três", "quatro", "cinco", "seis", "sete", "oito", "nove"]
        teens = ["dez", "onze", "doze", "treze", "quatorze", "quinze", "dezesseis", "dezessete", "dezoito", "dezenove"]
        dezenas = ["", "", "vinte", "trinta", "quarenta", "cinquenta", "sessenta", "setenta", "oitenta", "noventa"]
        centenas = ["", "cento", "duzentos", "trezentos", "quatrocentos", "quinhentos", "seiscentos", "setecentos", "oitocentos", "novecentos"]
        
        def _num_3(n):
            if n == 0: return ""
            if n == 100: return "cem"
            c = n // 100
            d = (n % 100) // 10
            u = n % 10
            res = []
            if c > 0: res.append(centenas[c])
            if d == 1: res.append(teens[u])
            else:
                if d > 1: res.append(dezenas[d])
                if u > 0: res.append(unidades[u])
            return " e ".join(res)

        if inteiro == 0 and centavos == 0:
            return "zero reais"
            
        partes = []
        milhares = inteiro // 1000
        resto = inteiro % 1000
        
        if milhares > 0:
            if milhares == 1:
                partes.append("um mil")
            else:
                partes.append(_num_3(milhares) + " mil")
        if resto > 0:
            partes.append(_num_3(resto))
            
        extenso_reais = " e ".join(partes) + (" real" if inteiro == 1 else " reais")
        
        if centavos > 0:
            extenso_centavos = _num_3(centavos) + (" centavo" if centavos == 1 else " centavos")
            return f"{extenso_reais} e {extenso_centavos}"
        return extenso_reais
    except Exception:
        return ""


def formatar_data_extenso(dt):
    if not dt:
        return ""
    meses = [
        "janeiro", "fevereiro", "março", "abril", "maio", "junho",
        "julho", "agosto", "setembro", "outubro", "novembro", "dezembro"
    ]
    return f"{dt.day:02d} de {meses[dt.month - 1]} de {dt.year}"


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def parse_date(date_str):
    if not date_str:
        return None
    try:
        return datetime.strptime(date_str, "%Y-%m-%d").date()
    except ValueError:
        return None


def normalizar_cpf(cpf):
    """Remove caracteres especiais do CPF deixando apenas números"""
    if not cpf:
        return ""
    return "".join(filter(str.isdigit, cpf))


@app.template_filter("mask_cpf")
def mask_cpf(value):
    if not value:
        return ""
    # Remove tudo que não for dígito para garantir a contagem correta
    digits = "".join(filter(str.isdigit, value))
    if len(digits) == 11:
        return f"***.{digits[3:6]}.{digits[6:9]}-**"
    return value


@app.template_filter("mask_phone")
def mask_phone(value):
    return sms_service.mascarar_telefone(value)


@app.template_filter("format_brt")
def format_brt_filter(value):
    return gestoor_sign_service.format_brt(value)


def registrar_log(acao, alvo, nivel="INFO", secretaria_id=None):
    try:
        user_id = current_user.id if current_user.is_authenticated else None
        sec_id = secretaria_id
        if sec_id is None and current_user.is_authenticated:
            sec_id = getattr(current_user, "secretaria_id", None)

        ip = None
        ua = None
        rota = None
        if has_request_context():
            ip = request.remote_addr
            ua = str(request.user_agent)[:250]
            rota = request.path[:250]

        log = LogAuditoria(
            usuario_id=user_id,
            secretaria_id=sec_id,
            nivel=nivel,
            acao=str(acao)[:250],
            alvo=str(alvo)[:495],
            ip_origem=ip,
            user_agent=ua,
            rota_acessada=rota,
        )
        db.session.add(log)
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        print(f"Erro log: {e}")


def registrar_violacao_acesso(alvo):
    """Registra tentativa de acesso fora do escopo da secretaria/permissão."""
    registrar_log("VIOLACAO_ESCOPO_BLOQUEADA", alvo, nivel="SECURITY")


def obter_dados_representante_secretaria(sec_obj):
    """Retorna os dados do representante oficial da Secretaria (priorizando GestorSecretaria ativo)."""
    if not sec_obj:
        return {
            "nome": "",
            "cargo": "",
            "cpf": "",
            "endereco": "",
            "tratamento": "Sr.(a)",
            "ato_nomeacao": "",
        }
    gestor = obter_gestor_ativo_secretaria(sec_obj.id)
    if gestor:
        rg_cpf = " / ".join(x for x in [gestor.cpf, gestor.rg] if x)
        return {
            "nome": (gestor.nome_completo or "").strip(),
            "cargo": (gestor.cargo_oficial or sec_obj.secretario_cargo or f"Secretário(a) de {sec_obj.nome}").strip(),
            "cpf": rg_cpf or (sec_obj.secretario_cpf or "").strip(),
            "endereco": (gestor.endereco or sec_obj.endereco or "").strip(),
            "tratamento": (gestor.tratamento or "Sr.(a)").strip(),
            "ato_nomeacao": contrato_template_service.formatar_ato_nomeacao(gestor),
        }
    return {
        "nome": (sec_obj.secretario_nome or "").strip(),
        "cargo": (sec_obj.secretario_cargo or f"Secretário(a) de {sec_obj.nome}").strip(),
        "cpf": (sec_obj.secretario_cpf or "").strip(),
        "endereco": (sec_obj.endereco or "").strip(),
        "tratamento": "Sr.(a)",
        "ato_nomeacao": (sec_obj.secretario_portaria or "").strip(),
    }


@app.context_processor
def inject_global_data():
    data = {
        "pending_count": 0,
        "notifications": [],
        "aviso_sistema": None,
        "mostrar_termo": False,
        "csrf_token": security.get_csrf_token,
        "has_perm": lambda perm: security.has_permission(current_user, perm),
        "user_role": security.normalize_role(current_user) if current_user.is_authenticated else "anonymous",
        "user_role_label": security.get_role_label(current_user) if current_user.is_authenticated else "",
        "is_global_scope": security.has_global_scope(current_user) if current_user.is_authenticated else False,
        "user_pode_indicadores_educacao": (
            current_user.is_authenticated
            and security.has_permission(current_user, "view_indicadores_educacao")
            and (
                security.has_global_scope(current_user)
                or educacao_indicadores_service.eh_secretaria_educacao(getattr(current_user, "secretaria", None))
            )
        ),
        "ROLE_METADATA": security.ROLE_METADATA,
    }

    if current_user.is_authenticated:
        if security.has_permission(current_user, "validate_cadastros"):
            try:
                q_pend = security.scope_query(
                    Funcionario.query.filter_by(validado=False), Funcionario, current_user
                )
                data["pending_count"] = q_pend.count()
            except Exception:
                pass
        try:
            q_logs = LogAuditoria.query
            if not security.has_global_scope(current_user):
                q_logs = q_logs.filter(
                    (LogAuditoria.nivel.is_(None)) | (LogAuditoria.nivel != "SECURITY")
                )
                if current_user.secretaria_id:
                    q_logs = q_logs.filter(LogAuditoria.secretaria_id == current_user.secretaria_id)
                else:
                    q_logs = q_logs.filter(LogAuditoria.usuario_id == current_user.id)
            data["notifications"] = (
                q_logs.order_by(LogAuditoria.data_hora.desc()).limit(5).all()
            )
        except Exception:
            pass

    return data

# --- ROTAS ---
@event.listens_for(Funcionario, 'before_update')
def auditar_edicao_funcionario(mapper, connection, target):
    if not has_request_context():
        return

    state = db.inspect(target)
    dados_antigos = {}
    dados_novos = {}

    for attr in state.attrs:
        hist = attr.history
        if hist.has_changes():
            val_antigo = hist.deleted[0] if hist.deleted else None
            val_novo = hist.added[0] if hist.added else None
            
            # Ignora atualizações do próprio sistema que não importam pra auditoria
            if attr.key not in ['token_validacao', 'cpf_limpo', 'foto_3x4_b64', 'foto_biometria']: 
                dados_antigos[attr.key] = str(val_antigo) if val_antigo is not None else ""
                dados_novos[attr.key] = str(val_novo) if val_novo is not None else ""

    if dados_antigos or dados_novos:
        try:
            usuario_id = current_user.id if current_user.is_authenticated else None
        except Exception:
            usuario_id = None

        alvo_texto = f"Ficha {target.nome} atualizada"

        connection.execute(
            LogAuditoria.__table__.insert(),
            {
                "usuario_id": usuario_id,
                "secretaria_id": target.secretaria_id,
                "nivel": "INFO",
                "acao": "EDIÇÃO MINUCIOSA",
                "alvo": alvo_texto,
                "tabela_afetada": "Funcionario",
                "registro_id": target.id,
                "dados_antigos": json.dumps(dados_antigos, ensure_ascii=False),
                "dados_novos": json.dumps(dados_novos, ensure_ascii=False),
                "ip_origem": request.remote_addr,
                "user_agent": str(request.user_agent)[:250],
                "rota_acessada": request.path[:250],
                "data_hora": datetime.utcnow()
            }
        )

@app.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for(security.get_default_home_endpoint(current_user)))
    return redirect(url_for("login"))


@app.route("/menu")
@login_required
def menu_principal():
    """Página Central de Menu (Hub Visual) exibida logo após o login."""
    # Locais de trabalho (escopados por secretaria/município) para o modal "Frequência por Unidade"
    locais_trabalho = []
    if security.has_permission(current_user, "view_ponto"):
        try:
            locais_trabalho = (
                security.scope_query(LocalTrabalho.query, LocalTrabalho, current_user)
                .order_by(LocalTrabalho.nome)
                .all()
            )
        except Exception:
            locais_trabalho = []

    # Contadores de pendências em tempo real para badges e sino de notificações
    atestados_pendentes_count = 0
    if security.has_permission(current_user, "view_atestados"):
        try:
            atest_q = JustificativaFalta.query.filter_by(status="PENDENTE")
            if not security.has_global_scope(current_user) and current_user.secretaria_id:
                atest_q = atest_q.join(Funcionario).filter(
                    Funcionario.secretaria_id == current_user.secretaria_id
                )
            atestados_pendentes_count = atest_q.count()
        except Exception:
            atestados_pendentes_count = 0

    solicitacoes_dados_pendentes_count = 0
    if security.has_permission(current_user, "view_solicitacoes_dados"):
        try:
            sol_q = SolicitacaoAlteracaoCadastral.query.filter_by(status="PENDENTE")
            if not security.has_global_scope(current_user) and current_user.secretaria_id:
                sol_q = sol_q.filter(
                    SolicitacaoAlteracaoCadastral.secretaria_id == current_user.secretaria_id
                )
            solicitacoes_dados_pendentes_count = sol_q.count()
        except Exception:
            solicitacoes_dados_pendentes_count = 0

    # Dados do Município (dinâmico, com fallback para Valença do Piauí)
    municipio_nome = "Valença do Piauí"
    municipio_uf = "PI"
    try:
        mun_id = security.get_user_municipio_id(current_user)
        mun = db.session.get(Municipio, mun_id) if mun_id else Municipio.query.first()
        if mun and (mun.nome or "").strip():
            nome_limpo = mun.nome.strip()
            nome_limpo = re.sub(
                r"^(?:prefeitura\s+municipal\s+de\s+|munic[ií]pio\s+de\s+)",
                "",
                nome_limpo,
                flags=re.IGNORECASE,
            ).strip()
            if nome_limpo:
                municipio_nome = nome_limpo
        if mun and (mun.uf or "").strip():
            municipio_uf = mun.uf.strip()
    except Exception:
        pass

    nome_usuario = (
        (current_user.nome_completo or "").strip()
        or (current_user.username or "Usuário").strip()
    )
    iniciais_usuario = "".join(
        parte[0].upper() for parte in nome_usuario.split()[:2] if parte
    ) or "US"

    secretaria_nome = ""
    try:
        if getattr(current_user, "secretaria", None) and current_user.secretaria.nome:
            secretaria_nome = current_user.secretaria.nome
    except Exception:
        secretaria_nome = ""

    return render_template(
        "menu_principal.html",
        locais_trabalho=locais_trabalho,
        atestados_pendentes_count=atestados_pendentes_count,
        solicitacoes_dados_pendentes_count=solicitacoes_dados_pendentes_count,
        municipio_nome=municipio_nome,
        municipio_uf=municipio_uf,
        nome_usuario=nome_usuario,
        iniciais_usuario=iniciais_usuario,
        secretaria_nome=secretaria_nome,
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip_key = f"login:{request.remote_addr}"
        limited, retry_after = security.login_rate_limiter.is_limited(ip_key, max_attempts=15, window_seconds=300)
        if limited:
            flash(f"Muitas tentativas de acesso. Aguarde {retry_after} segundos para tentar novamente.", "error")
            return render_template("login.html"), 429

        username = (request.form.get("user") or "").strip()
        password = request.form.get("pass") or ""
        user = User.query.filter_by(username=username).first()

        if user:
            # Verifica conta desativada
            if user.ativo is False:
                registrar_log("LOGIN_CONTA_INATIVA", f"Tentativa em conta desativada: {username}", nivel="SECURITY", secretaria_id=user.secretaria_id)
                flash("Esta conta está desativada. Procure o administrador.", "error")
                return render_template("login.html"), 403

            # Verifica bloqueio temporário por força bruta
            if user.bloqueado_ate and user.bloqueado_ate > datetime.utcnow():
                mins = max(1, int((user.bloqueado_ate - datetime.utcnow()).total_seconds() / 60) + 1)
                flash(f"Conta temporariamente bloqueada por excesso de tentativas. Aguarde {mins} minuto(s) ou solicite desbloqueio.", "error")
                return render_template("login.html"), 423

        if user and user.check_password(password):
            security.login_rate_limiter.reset(ip_key)
            user.tentativas_falhas = 0
            user.bloqueado_ate = None
            user.ultimo_login_em = datetime.utcnow()
            user.ultimo_login_ip = request.remote_addr
            db.session.commit()

            login_user(user)
            registrar_log("LOGIN", f"Acesso realizado ({user.role_label})", nivel="INFO", secretaria_id=user.secretaria_id)

            if not user.termo_aceito:
                flash("abrir_modal", "aviso_lgpd")

            return redirect(url_for(security.get_default_home_endpoint(user)))
        else:
            security.login_rate_limiter.register_failure(ip_key)
            if user:
                user.tentativas_falhas = (user.tentativas_falhas or 0) + 1
                if user.tentativas_falhas >= 5:
                    user.bloqueado_ate = datetime.utcnow() + timedelta(minutes=15)
                    db.session.commit()
                    registrar_log("BLOQUEIO_FORCA_BRUTA", f"Conta {username} bloqueada por 15 min após 5 falhas", nivel="SECURITY", secretaria_id=user.secretaria_id)
                    flash("Conta bloqueada por 15 minutos após 5 tentativas inválidas.", "error")
                    return render_template("login.html"), 423
                db.session.commit()
            flash("Usuário ou senha inválidos.", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    reason = request.args.get("reason")
    logout_user()
    if reason == "inactivity":
        flash("Sua sessão foi encerrada após 15 minutos de inatividade por motivos de segurança.", "warning")
    return redirect(url_for("login"))


@app.route("/api/ping_session", methods=["POST", "GET"])
def ping_session():
    if current_user and current_user.is_authenticated:
        session.permanent = True
        session.modified = True
        return jsonify({"success": True, "message": "Sessão renovada com sucesso."})
    return jsonify({"success": False, "message": "Usuário não autenticado."}), 401


@app.route("/validar", methods=["GET"])
def validar_documento():
    token = (request.args.get("codigo") or "").strip()
    funcionario = None
    assinatura = None
    contrato_val = None
    certidao_val = None
    certidao_periodos = []
    erro = None
    if token:
        # 0. Tenta validar como Certidão de Tempo de Serviço (CTS)
        certidao_val = CertidaoTempoServico.query.filter_by(codigo_validacao=token).first()
        if certidao_val:
            try:
                certidao_periodos = json.loads(certidao_val.periodos_json or "[]")
            except Exception:
                certidao_periodos = []
        else:
            # 1. Tenta validar como código único do GESTOOR SIGN (Contrato Eletrônico)
            assinatura = AssinaturaContrato.query.filter_by(codigo_validacao=token).first()
            if not assinatura:
                contrato_tmp = ContratoGerado.query.filter_by(codigo_validacao=token).first()
                if contrato_tmp:
                    assinatura = (
                        AssinaturaContrato.query.filter_by(contrato_id=contrato_tmp.id)
                        .order_by(AssinaturaContrato.id.desc())
                        .first()
                    )
            if assinatura:
                contrato_val = db.session.get(ContratoGerado, assinatura.contrato_id)
            else:
                # 2. Fallback: validação de Ficha Cadastral de Servidor
                funcionario = Funcionario.query.filter_by(token_validacao=token).first()
                if not funcionario:
                    erro = "Documento Inválido ou Não Encontrado."
    return render_template(
        "validar.html",
        funcionario=funcionario,
        assinatura=assinatura,
        contrato_val=contrato_val,
        certidao_val=certidao_val,
        certidao_periodos=certidao_periodos,
        erro=erro,
        codigo_digitado=token,
    )


@app.route("/get_historico/<int:id>")
@login_required
def get_historico(id):
    if not security.has_permission(current_user, "view_rh"):
        return "Acesso negado", 403
    f = db.session.get(Funcionario, id)
    if not f or not security.can_access_record(current_user, f):
        registrar_violacao_acesso(f"HistoricoLotacao funcionario_id={id}")
        return "Acesso negado", 403
    hist = (
        HistoricoLotacao.query.filter_by(funcionario_id=id)
        .order_by(HistoricoLotacao.data_mudanca.desc())
        .all()
    )
    html = ""
    if not hist:
        html = '<tr><td colspan="4" class="text-center p-4 text-gray-500">Nenhuma movimentação registrada.</td></tr>'
    for h in hist:
        nome_usuario = h.quem_mudou.username if h.quem_mudou else "Sistema"
        html += f"""<tr class="border-b border-gray-100"><td class="p-3 text-xs text-gray-500">{h.data_mudanca.strftime('%d/%m/%Y %H:%M')}</td><td class="p-3 text-sm font-medium">{h.antiga_secretaria}<br><span class="text-xs text-gray-400">{h.antigo_local}</span></td><td class="p-3 text-sm">{h.antiga_funcao}</td><td class="p-3 text-xs text-blue-600 font-bold">{nome_usuario}</td></tr>"""
    return html


@app.route("/validar_cadastros")
@login_required
@security.require_permission("validate_cadastros")
def validar_cadastros():
    secretaria_id = request.args.get("secretaria_id")
    busca = request.args.get("busca")
    page = request.args.get("page", 1, type=int)

    query = security.scope_query(Funcionario.query, Funcionario, current_user)
    if secretaria_id and security.has_global_scope(current_user):
        query = query.filter_by(secretaria_id=secretaria_id)
    if busca:
        term = f"%{busca.upper()}%"
        query = query.filter(
            (Funcionario.nome.like(term)) | (Funcionario.cpf.like(term))
        )

    pagination = query.order_by(
        Funcionario.validado.asc(), Funcionario.nome.asc()
    ).paginate(page=page, per_page=20, error_out=False)
    funcionarios = pagination.items
    secretarias = (
        Secretaria.query.order_by(Secretaria.nome).all()
        if security.has_global_scope(current_user)
        else Secretaria.query.filter_by(id=current_user.secretaria_id).all()
    )
    return render_template(
        "validar_cadastros.html",
        funcionarios=funcionarios,
        secretarias=secretarias,
        pagination=pagination,
    )


@app.route("/aprovar_cadastro/<int:id>", methods=["GET", "POST"])
@login_required
@security.require_permission("validate_cadastros")
def aprovar_cadastro(id):
    func_obj = db.session.get(Funcionario, id)
    if func_obj:
        if not security.can_access_record(current_user, func_obj):
            registrar_violacao_acesso(f"Aprovar cadastro funcionario_id={id}")
            flash("Acesso negado: servidor pertence a outra secretaria.", "error")
            return redirect(url_for("validar_cadastros"))
        func_obj.validado = True
        db.session.commit()
        registrar_log("VALIDOU CADASTRO", func_obj.nome, secretaria_id=func_obj.secretaria_id)
        flash(f"Cadastro de {func_obj.nome} validado com sucesso!", "success")
    return redirect(url_for("validar_cadastros"))


@app.route("/revogar_validacao/<int:id>", methods=["GET", "POST"])
@login_required
@security.require_permission("validate_cadastros")
def revogar_validacao(id):
    func_obj = db.session.get(Funcionario, id)
    if func_obj:
        if not security.can_access_record(current_user, func_obj):
            registrar_violacao_acesso(f"Revogar validacao funcionario_id={id}")
            flash("Acesso negado: servidor pertence a outra secretaria.", "error")
            return redirect(url_for("validar_cadastros"))
        func_obj.validado = False
        db.session.commit()
        registrar_log("REVOGOU VALIDACAO", func_obj.nome, secretaria_id=func_obj.secretaria_id)
        flash(f"Validação de {func_obj.nome} revogada com sucesso!", "success")
    return redirect(url_for("validar_cadastros"))


@app.route("/exportar_pendentes")
@login_required
@security.require_permission("validate_cadastros")
def exportar_pendentes():
    secretaria_id = request.args.get("secretaria_id")
    busca = request.args.get("busca")

    query = security.scope_query(
        Funcionario.query.filter_by(validado=False), Funcionario, current_user
    )

    if secretaria_id and security.has_global_scope(current_user):
        query = query.filter_by(secretaria_id=secretaria_id)
    if busca:
        term = f"%{busca.upper()}%"
        query = query.filter(
            (Funcionario.nome.like(term)) | (Funcionario.cpf.like(term))
        )

    funcionarios = query.order_by(Funcionario.nome.asc()).all()

    output = io.StringIO()
    writer = csv.writer(output, delimiter=";")
    writer.writerow(["Nome", "CPF", "Secretaria", "Função", "Vínculo", "Data Criação"])
    for f in funcionarios:
        writer.writerow(
            [
                f.nome,
                f.cpf,
                f.secretaria.nome if f.secretaria else "",
                f.funcao.nome if f.funcao else "",
                f.tipo_vinculo,
                f.data_criacao.strftime("%d/%m/%Y") if f.data_criacao else "",
            ]
        )
    output.seek(0)
    return Response(
        "\ufeff" + output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=pendentes_validacao.csv"},
    )


@app.route("/recisoes")
@login_required
@security.require_permission("view_rescisoes")
def pagina_recisoes():
    ativos_q = security.scope_query(
        Funcionario.query.filter((Funcionario.ativo == True) | (Funcionario.ativo.is_(None))),
        Funcionario,
        current_user,
    )
    ativos = ativos_q.order_by(Funcionario.nome).all()

    locais_q = security.scope_query(LocalTrabalho.query, LocalTrabalho, current_user)
    locais = locais_q.order_by(LocalTrabalho.nome).all()

    historico_q = security.scope_query(RescisaoHistorico.query, RescisaoHistorico, current_user)
    historico = historico_q.order_by(RescisaoHistorico.data_geracao.desc()).all()
    return render_template(
        "recisao_painel.html",
        ativos=ativos,
        historico=historico,
        locais=locais,
        motivos_desligamento=exercicios_service.MOTIVOS_DESLIGAMENTO,
    )


@app.route("/admin", methods=["GET", "POST"])
@login_required
@security.require_permission("view_admin_panel")
def admin_dashboard():
    is_global = security.has_global_scope(current_user)

    if request.method == "POST":
        # CRIAR SECRETARIA (Apenas Super Admin)
        if "create_secretaria" in request.form:
            if not security.has_permission(current_user, "manage_secretarias"):
                flash("Acesso negado: apenas Master TI pode criar secretarias.", "error")
                return redirect(url_for("admin_dashboard", tab="config"))
            nome_sec = (request.form.get("nome_secretaria") or "").strip().upper()
            sigla_sec = (request.form.get("sigla_secretaria") or "").strip().upper() or None
            secretario_nome = (request.form.get("secretario_nome") or "").strip().upper() or None
            if nome_sec and not Secretaria.query.filter_by(nome=nome_sec).first():
                nova_sec = Secretaria(
                    nome=nome_sec,
                    sigla=sigla_sec,
                    secretario_nome=secretario_nome,
                    secretario_cargo=f"Secretário(a) de {nome_sec}",
                    ativa=True,
                )
                db.session.add(nova_sec)
                db.session.commit()
                registrar_log("CRIOU SECRETARIA", nome_sec, secretaria_id=nova_sec.id)
                flash(f"Secretaria '{nome_sec}' criada com sucesso!", "success")
            else:
                flash("Secretaria já existe ou nome inválido.", "error")
            return redirect(url_for("admin_dashboard", tab="config"))

        # CRIAR FUNCAO (por Secretaria ou Compartilhada para perfis globais)
        if "create_funcao" in request.form:
            if not security.has_permission(current_user, "manage_funcoes"):
                flash("Acesso negado.", "error")
                return redirect(url_for("admin_dashboard", tab="config"))
            nome_funcao = (request.form.get("nome_funcao") or "").strip().upper()
            compartilhada_flag = bool(request.form.get("compartilhada") == "1") and is_global
            if compartilhada_flag:
                sec_func_id = None
            elif is_global:
                sec_func_id = request.form.get("secretaria_id", type=int) or current_user.secretaria_id
            else:
                sec_func_id = current_user.secretaria_id

            if not nome_funcao:
                flash("Informe o nome da função.", "error")
                return redirect(url_for("admin_dashboard", tab="config", sec_cfg=sec_func_id or ""))

            dup_q = Funcao.query.filter(func.upper(Funcao.nome) == nome_funcao)
            if sec_func_id is None:
                dup_q = dup_q.filter(Funcao.secretaria_id.is_(None))
            else:
                dup_q = dup_q.filter(Funcao.secretaria_id == sec_func_id)

            if dup_q.first():
                flash(f'A função "{nome_funcao}" já existe nesta secretaria.', "warning")
            else:
                db.session.add(
                    Funcao(
                        nome=nome_funcao,
                        secretaria_id=sec_func_id,
                        compartilhada=compartilhada_flag,
                    )
                )
                db.session.commit()
                registrar_log("CRIOU FUNCAO", nome_funcao, secretaria_id=sec_func_id)
                flash(f'Função "{nome_funcao}" criada com sucesso!', "success")
            return redirect(url_for("admin_dashboard", tab="config", sec_cfg=sec_func_id or ""))

        if "create_local" in request.form:
            if not security.has_permission(current_user, "manage_locais"):
                flash("Acesso negado.", "error")
                return redirect(url_for("admin_dashboard", tab="config"))
            nome = (request.form.get("nome_local") or "").strip()
            lat = request.form.get("latitude")
            lng = request.form.get("longitude")
            raio = request.form.get("raio_permitido")
            tipo_unidade = (request.form.get("tipo_unidade") or "UNIDADE").strip().upper()

            if is_global:
                sec_local_id = request.form.get("secretaria_id", type=int) or current_user.secretaria_id
            else:
                sec_local_id = current_user.secretaria_id

            if nome:
                dup_loc = LocalTrabalho.query.filter(
                    func.upper(LocalTrabalho.nome) == nome.upper(),
                    LocalTrabalho.secretaria_id == sec_local_id,
                ).first()
                if dup_loc:
                    flash(f'O local "{nome}" já está cadastrado nesta secretaria.', "warning")
                    return redirect(url_for("admin_dashboard", tab="config", sec_cfg=sec_local_id or ""))

                latitude = float(lat) if lat and lat.strip() else None
                longitude = float(lng) if lng and lng.strip() else None
                raio_permitido = int(raio) if raio and raio.strip() else 50
                sec_local_obj = db.session.get(Secretaria, sec_local_id) if sec_local_id else None
                anos_ofertados_str = None
                if educacao_indicadores_service.eh_secretaria_educacao(sec_local_obj) or tipo_unidade == "ESCOLA":
                    anos_ofertados_str = educacao_indicadores_service.serializar_anos_ofertados(
                        request.form.getlist("anos_ofertados")
                    )

                novo_local = LocalTrabalho(
                    nome=nome,
                    secretaria_id=sec_local_id,
                    tipo_unidade=tipo_unidade,
                    latitude=latitude,
                    longitude=longitude,
                    raio_permitido=raio_permitido,
                    anos_ofertados=anos_ofertados_str,
                    ativa=True,
                )
                db.session.add(novo_local)
                db.session.commit()
                registrar_log("CRIOU LOCAL", nome, secretaria_id=sec_local_id)
                flash(f'Local "{nome}" cadastrado com sucesso!', "success")
            return redirect(url_for("admin_dashboard", tab="config", sec_cfg=sec_local_id or ""))

        # CRIAR PADRINHO
        if "create_padrinho" in request.form:
            if not security.has_permission(current_user, "manage_padrinhos"):
                flash("Acesso negado: apenas Prefeito/Estratégia/Master podem gerenciar padrinhos.", "error")
                return redirect(url_for("admin_dashboard", tab="config"))
            nome_padrinho = (request.form.get("nome_padrinho") or "").strip().upper()
            if nome_padrinho and not Padrinho.query.filter_by(nome=nome_padrinho).first():
                db.session.add(Padrinho(nome=nome_padrinho))
                db.session.commit()
                registrar_log("CRIOU PADRINHO", nome_padrinho)
                flash("Padrinho/Indicador criado!", "success")
            return redirect(url_for("admin_dashboard", tab="config"))

        # CRIAR USUÁRIO (Apenas Super Admin)
        elif "create_user" in request.form:
            if not security.has_permission(current_user, "manage_users"):
                flash("Acesso negado: apenas Master TI pode criar usuários.", "error")
                return redirect(url_for("admin_dashboard", tab="config"))
            username = (request.form.get("username") or "").strip()
            nome_completo = (request.form.get("nome_completo") or "").strip().upper() or None
            email_user = (request.form.get("email") or "").strip() or None
            sec_id_form = request.form.get("secretaria_id", type=int)
            local_id_form = request.form.get("local_trabalho_id", type=int)
            role_form = (request.form.get("role") or "rh_secretaria").strip()
            senha_form = request.form.get("password") or ""

            if role_form not in security.ROLE_METADATA and role_form not in security.LEGACY_ROLE_MAP:
                flash("Nível de acesso inválido.", "error")
                return redirect(url_for("admin_dashboard", tab="config"))

            norm_role = security.LEGACY_ROLE_MAP.get(role_form, role_form)
            if norm_role == "super_admin" and not security.is_super_admin(current_user):
                flash("Acesso negado: apenas Super Admin (TI) pode criar usuários Super Admin.", "error")
                return redirect(url_for("admin_dashboard", tab="config"))
            role_scope = security.ROLE_METADATA[norm_role]["scope"]

            if role_scope != "global" and not sec_id_form:
                flash("Erro: Selecione uma Secretaria para este nível de acesso!", "error")
                return redirect(url_for("admin_dashboard", tab="config"))
            if norm_role == "chefe_unidade" and not local_id_form:
                flash("Erro: Selecione o Local de Trabalho para o Chefe de Unidade!", "error")
                return redirect(url_for("admin_dashboard", tab="config"))

            ok_pwd, msg_pwd = security.validate_password_strength(senha_form)
            if not ok_pwd:
                flash(f"Senha fraca: {msg_pwd}", "error")
                return redirect(url_for("admin_dashboard", tab="config"))

            if not User.query.filter_by(username=username).first():
                is_admin_bool = norm_role == "super_admin"
                u = User(
                    username=username,
                    nome_completo=nome_completo,
                    email=email_user,
                    secretaria_id=sec_id_form,
                    local_trabalho_id=local_id_form if norm_role == "chefe_unidade" else None,
                    role=norm_role,
                    is_admin=is_admin_bool,
                    ativo=True,
                )
                u.set_password(senha_form)
                db.session.add(u)
                db.session.commit()
                registrar_log("CRIOU USUÁRIO", f"{username} [{norm_role}] (Sec ID: {sec_id_form})", secretaria_id=sec_id_form)
                flash(f"Usuário {username} ({security.get_role_label(norm_role)}) criado com sucesso!", "success")
            else:
                flash("Usuário já existe!", "error")
            return redirect(url_for("admin_dashboard", tab="config"))

    # --- LÓGICA DE FILTRAGEM COM ISOLAMENTO MULTI-SECRETARIAS ---
    filtro_secretaria = request.args.get("secretaria_id") if is_global else str(current_user.secretaria_id or "")
    filtro_vinculo = request.args.get("tipo_vinculo")
    filtro_indicacao = request.args.get("padrinho_id") if security.has_permission(current_user, "view_padrinhos") else None
    filtro_funcao = request.args.get("funcao_id")
    filtro_local = request.args.get("local_trabalho_id")
    busca_termo = request.args.get("busca_termo")

    base_ativos = security.scope_query(
        Funcionario.query.filter((Funcionario.ativo == True) | (Funcionario.ativo.is_(None))),
        Funcionario,
        current_user,
    )
    query = base_ativos

    if filtro_secretaria and is_global:
        query = query.filter_by(secretaria_id=filtro_secretaria)
    if filtro_vinculo:
        query = query.filter_by(tipo_vinculo=filtro_vinculo)
    if filtro_indicacao:
        query = query.filter_by(padrinho_id=filtro_indicacao)
    if filtro_funcao:
        query = query.filter_by(funcao_id=filtro_funcao)
    if filtro_local:
        query = query.filter_by(local_trabalho_id=filtro_local)

    if busca_termo:
        termo = f"%{busca_termo.upper()}%"
        query = query.filter(
            (Funcionario.nome.like(termo)) | (Funcionario.cpf.like(termo))
        )

    funcionarios_filtrados = query.order_by(Funcionario.nome).all()
    total_filtrado = len(funcionarios_filtrados)
    custo_folha_total = round(sum((f.remuneracao_valor or 0.0) for f in funcionarios_filtrados), 2)

    lista_padrinhos = (
        Padrinho.query.order_by(Padrinho.nome).all()
        if security.has_permission(current_user, "view_padrinhos")
        else []
    )

    stats_sec_q = (
        db.session.query(Secretaria.nome, func.count(Funcionario.id))
        .join(Funcionario)
        .filter((Funcionario.ativo == True) | (Funcionario.ativo.is_(None)))
    )
    if not is_global:
        stats_sec_q = stats_sec_q.filter(Funcionario.secretaria_id == current_user.secretaria_id)
    stats_secretaria = {s[0]: s[1] for s in stats_sec_q.group_by(Secretaria.nome).all()}

    stats_vinculo_q = (
        db.session.query(Funcionario.tipo_vinculo, func.count(Funcionario.id))
        .filter((Funcionario.ativo == True) | (Funcionario.ativo.is_(None)))
    )
    if not is_global:
        stats_vinculo_q = stats_vinculo_q.filter(Funcionario.secretaria_id == current_user.secretaria_id)
    stats_vinculo = {
        (v[0] if v[0] else "Não Informado"): v[1]
        for v in stats_vinculo_q.group_by(Funcionario.tipo_vinculo).all()
    }

    count_validados = base_ativos.filter(Funcionario.validado == True).count()
    count_pendentes = base_ativos.filter(Funcionario.validado == False).count()
    stats_validacao = {"Aptos": count_validados, "Pendentes": count_pendentes}

    locais_stats_query = (
        db.session.query(LocalTrabalho.nome, func.count(Funcionario.id))
        .join(Funcionario, Funcionario.local_trabalho_id == LocalTrabalho.id)
        .filter((Funcionario.ativo == True) | (Funcionario.ativo.is_(None)))
    )
    if not is_global:
        locais_stats_query = locais_stats_query.filter(
            Funcionario.secretaria_id == current_user.secretaria_id
        )
    elif filtro_secretaria:
        locais_stats_query = locais_stats_query.filter(
            Funcionario.secretaria_id == filtro_secretaria
        )
    locais_stats = (
        locais_stats_query.group_by(LocalTrabalho.nome)
        .order_by(func.count(Funcionario.id).desc())
        .all()
    )

    page_auditoria = request.args.get('page_auditoria', 1, type=int)
    per_page_auditoria = request.args.get('per_page_auditoria', 100, type=int)
    logs_q = LogAuditoria.query
    if not is_global:
        logs_q = logs_q.filter(
            LogAuditoria.secretaria_id == current_user.secretaria_id,
            LogAuditoria.acao != "ALERTA_ACUMULO_CPF",
        )
    logs_pagination = logs_q.order_by(LogAuditoria.data_hora.desc()).paginate(
        page=page_auditoria, per_page=per_page_auditoria, error_out=False
    )
    logs = logs_pagination.items

    secretarias = (
        Secretaria.query.order_by(Secretaria.nome).all()
        if is_global
        else Secretaria.query.filter_by(id=current_user.secretaria_id).all()
    )
    users = (
        User.query.order_by(User.username).all()
        if security.has_permission(current_user, "manage_users")
        else []
    )
    if is_global:
        funcoes = Funcao.query.order_by(Funcao.nome).all()
    else:
        funcoes = (
            Funcao.query.filter(
                (Funcao.secretaria_id == current_user.secretaria_id)
                | (Funcao.compartilhada.is_(True))
            )
            .order_by(Funcao.nome)
            .all()
        )
    locais_trabalho = security.scope_query(
        LocalTrabalho.query, LocalTrabalho, current_user
    ).order_by(LocalTrabalho.nome).all()

    sec_cfg_param = request.args.get("sec_cfg", type=int)
    if is_global:
        sec_cfg_inicial = sec_cfg_param or (secretarias[0].id if secretarias else None)
    else:
        sec_cfg_inicial = current_user.secretaria_id

    # Assinatura oficial do gestor da secretaria filtrada (ou do usuário) para impressão de relatórios do Admin
    sec_rel_id = int(filtro_secretaria) if (is_global and filtro_secretaria and str(filtro_secretaria).isdigit()) else (None if is_global else current_user.secretaria_id)
    assinatura_relatorio_admin = obter_assinatura_oficial_secretaria(sec_rel_id) if sec_rel_id else None

    try:
        atest_q = security.scope_query(
            JustificativaFalta.query.filter_by(status='PENDENTE'),
            JustificativaFalta,
            current_user,
        )
        atestados_pendentes_count = atest_q.count()
    except Exception:
        atestados_pendentes_count = 0

    try:
        sol_dados_q = security.scope_query(
            SolicitacaoAlteracaoCadastral.query.filter_by(status="PENDENTE"),
            SolicitacaoAlteracaoCadastral,
            current_user,
        )
        solicitacoes_dados_pendentes_count = sol_dados_q.count()
    except Exception:
        solicitacoes_dados_pendentes_count = 0

    return render_template(
        "admin.html",
        secretarias=secretarias,
        funcoes=funcoes,
        locais_trabalho=locais_trabalho,
        padrinhos=lista_padrinhos,
        users=users,
        funcionarios=funcionarios_filtrados,
        total_geral=total_filtrado,
        custo_folha_total=custo_folha_total,
        stats_secretaria=stats_secretaria,
        stats_vinculo=stats_vinculo,
        stats_validacao=stats_validacao,
        locais_stats=locais_stats,
        logs=logs,
        atestados_pendentes_count=atestados_pendentes_count,
        solicitacoes_dados_pendentes_count=solicitacoes_dados_pendentes_count,
        sec_cfg_inicial=sec_cfg_inicial,
        variaveis_contrato=contrato_template_service.VARIAVEIS_CONTRATO,
        assinatura_relatorio_admin=assinatura_relatorio_admin,
        filtros={
            "sec": filtro_secretaria if is_global else "",
            "vinculo": filtro_vinculo,
            "indicacao": filtro_indicacao,
            "busca": busca_termo,
            "funcao": filtro_funcao,
            "local": filtro_local,
        },
        role=current_user.normalized_role,
        is_admin=security.is_super_admin(current_user),
    )


@app.route("/processar_recisao", methods=["POST"])
@login_required
@security.require_permission("manage_rescisoes")
def processar_recisao():
    id_func = request.form.get("id_funcionario")
    data_inicio_str = request.form.get("data_inicio")
    data_saida_str = request.form.get("data_saida")
    motivo_desligamento = (request.form.get("motivo_desligamento") or "").strip() or exercicios_service.MOTIVOS_DESLIGAMENTO[0]
    observacao_restrita_rh = (request.form.get("observacao_restrita_rh") or "").strip() or None
    impedimento_ate = parse_date(request.form.get("impedimento_recontratacao_ate"))
    motivo_impedimento = (request.form.get("motivo_impedimento") or "").strip() or None

    dt_ini = parse_date(data_inicio_str)
    dt_sai = parse_date(data_saida_str)

    funcionario = db.session.get(Funcionario, id_func)
    if not funcionario:
        flash("Servidor não encontrado", "error")
        return redirect(url_for("pagina_recisoes"))

    if not security.can_access_record(current_user, funcionario):
        registrar_violacao_acesso(f"Rescisao funcionario_id={id_func}")
        flash("Acesso negado: servidor pertence a outra secretaria.", "error")
        return redirect(url_for("pagina_recisoes"))

    if not dt_ini:
        dt_ini = funcionario.dt_inicio
    if not dt_sai:
        dt_sai = date.today()

    try:
        local_nome_snap = funcionario.local_trabalho.nome if funcionario.local_trabalho else (funcionario.lotacao or "Não Definido")
        nova_rescisao = RescisaoHistorico(
            secretaria_id=funcionario.secretaria_id,
            funcionario_id=funcionario.id,
            ano_exercicio=dt_sai.year if dt_sai else date.today().year,
            local_trabalho=local_nome_snap,
            nome=funcionario.nome,
            cpf=funcionario.cpf,
            rg=funcionario.rg,
            endereco=funcionario.endereco,
            funcao=funcionario.funcao.nome if funcionario.funcao else "N/A",
            num_contrato=funcionario.num_vinculo,
            motivo_desligamento=motivo_desligamento,
            observacao_restrita_rh=observacao_restrita_rh,
            impedimento_recontratacao_ate=impedimento_ate,
            data_inicio=dt_ini,
            data_saida=dt_sai,
        )
        db.session.add(nova_rescisao)
        db.session.flush()

        exercicios_service.registrar_snapshot_rescisao(
            db=db,
            models={"HistoricoVinculoExercicio": HistoricoVinculoExercicio},
            funcionario=funcionario,
            dt_inicio=dt_ini,
            dt_saida=dt_sai,
            user_id=current_user.id,
            rescisao_id=nova_rescisao.id,
            motivo_desligamento=motivo_desligamento,
            observacao_restrita_rh=observacao_restrita_rh,
            impedimento_recontratacao_ate=impedimento_ate,
            motivo_impedimento=motivo_impedimento,
        )

        dados_doc = {
            "nome": funcionario.nome,
            "funcao": funcionario.funcao.nome if funcionario.funcao else "N/A",
            "data_inicio": dt_ini,
            "data_saida": dt_sai,
            "cpf": funcionario.cpf,
            "rg": funcionario.rg,
            "endereco": funcionario.endereco,
            "num_contrato": funcionario.num_vinculo,
            "secretaria_nome": funcionario.secretaria.nome if funcionario.secretaria else "",
        }

        funcionario.ativo = False
        funcionario.dt_termino = dt_sai
        if dt_ini:
            funcionario.dt_inicio = dt_ini

        nome_servidor = funcionario.nome
        sec_id_func = funcionario.secretaria_id
        db.session.commit()

        registrar_log("GEROU RESCISAO", nome_servidor, secretaria_id=sec_id_func)

        fuso_br = pytz.timezone('America/Sao_Paulo')
        agora_br = datetime.now(fuso_br).replace(tzinfo=None)

        return render_template(
            "recisao_documento.html",
            f=dados_doc,
            data_atual=agora_br,
            assinatura_gestor=obter_assinatura_oficial_secretaria(sec_id_func),
        )

    except Exception as e:
        db.session.rollback()
        flash(f"Erro ao processar baixa: {str(e)}", "error")
        return redirect(url_for("pagina_recisoes"))


@app.route("/api/servidores_por_local")
@login_required
@security.require_permission("view_rh", api=True)
def api_servidores_por_local():
    local_id = request.args.get("local_id")
    if not local_id:
        return jsonify([])

    servidores_q = security.scope_query(
        Funcionario.query.filter(
            Funcionario.local_trabalho_id == local_id,
            (Funcionario.ativo == True) | (Funcionario.ativo.is_(None)),
        ),
        Funcionario,
        current_user,
    )
    servidores = servidores_q.order_by(Funcionario.nome).all()

    resultado = []
    for s in servidores:
        dt_ini_str = s.dt_inicio.strftime("%d/%m/%Y") if s.dt_inicio else "N/D"
        resultado.append({
            "id": s.id,
            "nome": s.nome,
            "cpf": s.cpf or "N/D",
            "funcao": s.funcao.nome if s.funcao else "N/A",
            "dt_inicio": dt_ini_str,
            "dt_inicio_iso": s.dt_inicio.strftime("%Y-%m-%d") if s.dt_inicio else ""
        })
    return jsonify(resultado)


@app.route("/processar_recisao_massa", methods=["POST"])
@login_required
@security.require_permission("manage_rescisoes")
def processar_recisao_massa():
    local_id = request.form.get("local_id")
    data_saida_str = request.form.get("data_saida")
    func_ids = request.form.getlist("func_ids")
    motivo_desligamento = (request.form.get("motivo_desligamento") or "").strip() or exercicios_service.MOTIVOS_DESLIGAMENTO[0]
    observacao_restrita_rh = (request.form.get("observacao_restrita_rh") or "").strip() or None
    impedimento_ate = parse_date(request.form.get("impedimento_recontratacao_ate"))

    dt_sai = parse_date(data_saida_str) or date.today()

    if not func_ids:
        flash("Nenhum servidor foi selecionado para rescisão em massa.", "error")
        return redirect(url_for("pagina_recisoes"))

    local_obj = db.session.get(LocalTrabalho, local_id) if local_id else None
    if local_obj and not security.can_access_record(current_user, local_obj):
        registrar_violacao_acesso(f"Rescisao massa local_id={local_id}")
        flash("Acesso negado: local pertence a outra secretaria.", "error")
        return redirect(url_for("pagina_recisoes"))

    local_nome = local_obj.nome if local_obj else "Local Desconhecido"

    count = 0
    try:
        for fid in func_ids:
            func_obj = db.session.get(Funcionario, int(fid))
            if (
                func_obj
                and security.can_access_record(current_user, func_obj)
                and (func_obj.ativo is True or func_obj.ativo is None)
            ):
                dt_ini = func_obj.dt_inicio or date.today()
                local_nome_f = func_obj.local_trabalho.nome if func_obj.local_trabalho else (func_obj.lotacao or local_nome)
                nova_rescisao = RescisaoHistorico(
                    secretaria_id=func_obj.secretaria_id,
                    funcionario_id=func_obj.id,
                    ano_exercicio=dt_sai.year if dt_sai else date.today().year,
                    local_trabalho=local_nome_f,
                    nome=func_obj.nome,
                    cpf=func_obj.cpf,
                    rg=func_obj.rg,
                    endereco=func_obj.endereco,
                    funcao=func_obj.funcao.nome if func_obj.funcao else "N/A",
                    num_contrato=func_obj.num_vinculo,
                    motivo_desligamento=motivo_desligamento,
                    observacao_restrita_rh=observacao_restrita_rh,
                    impedimento_recontratacao_ate=impedimento_ate,
                    data_inicio=dt_ini,
                    data_saida=dt_sai,
                )
                db.session.add(nova_rescisao)
                db.session.flush()

                exercicios_service.registrar_snapshot_rescisao(
                    db=db,
                    models={"HistoricoVinculoExercicio": HistoricoVinculoExercicio},
                    funcionario=func_obj,
                    dt_inicio=dt_ini,
                    dt_saida=dt_sai,
                    user_id=current_user.id,
                    rescisao_id=nova_rescisao.id,
                    motivo_desligamento=motivo_desligamento,
                    observacao_restrita_rh=observacao_restrita_rh,
                    impedimento_recontratacao_ate=impedimento_ate,
                )

                func_obj.ativo = False
                func_obj.dt_termino = dt_sai
                count += 1

        db.session.commit()
        registrar_log("RESCISAO EM MASSA", f"{count} servidores inativados em {local_nome}")
        flash(f"Rescisão em massa concluída com sucesso! {count} servidores foram inativados.", "success")
    except Exception as e:
        db.session.rollback()
        flash(f"Erro ao processar rescisão em massa: {str(e)}", "error")

    return redirect(url_for("pagina_recisoes"))


@app.route("/api/buscar_servidor_inativo_cpf")
@login_required
@security.require_permission("write_rh", api=True)
def buscar_servidor_inativo_cpf():
    cpf_raw = request.args.get("cpf", "").strip()
    cpf_clean = re.sub(r"\D", "", cpf_raw)
    if not cpf_clean or len(cpf_clean) != 11:
        return jsonify({"encontrado": False})

    # Busca indexada e isolada por secretaria!
    q = security.scope_query(
        Funcionario.query.filter(
            Funcionario.ativo == False,
            (Funcionario.cpf_limpo == cpf_clean) | (Funcionario.cpf == cpf_raw),
        ),
        Funcionario,
        current_user,
    )
    func_inativo = q.order_by(Funcionario.id.desc()).first()

    if not func_inativo:
        return jsonify({"encontrado": False})

    # Verifica se já existe um cadastro ATIVO com este mesmo CPF na mesma secretaria
    ja_ativo_obj = Funcionario.query.filter(
        Funcionario.secretaria_id == func_inativo.secretaria_id,
        (Funcionario.ativo == True) | (Funcionario.ativo.is_(None)),
        (Funcionario.cpf_limpo == cpf_clean) | (Funcionario.cpf == cpf_raw),
    ).first()
    if ja_ativo_obj:
        return jsonify({
            "encontrado": False,
            "ja_ativo": True,
            "ativo_nome": ja_ativo_obj.nome,
            "ativo_vinculo": ja_ativo_obj.num_vinculo or "",
        })

    lots_prof = (
        ProfessorLotacaoPedagogica.query.filter_by(funcionario_id=func_inativo.id, ativo=True)
        .order_by(ProfessorLotacaoPedagogica.principal.desc(), ProfessorLotacaoPedagogica.ano_escolar.asc())
        .all()
    )
    lots_agrupadas = (
        educacao_indicadores_service.agrupar_lotacoes_professor(lots_prof).get("escolas", [])
        if lots_prof
        else []
    )

    return jsonify({
        "encontrado": True,
        "funcionario": {
            "id": func_inativo.id,
            "secretaria_id": func_inativo.secretaria_id or "",
            "nome": func_inativo.nome or "",
            "cpf": func_inativo.cpf or "",
            "rg": func_inativo.rg or "",
            "orgao_emissor_rg": func_inativo.orgao_emissor_rg or "",
            "data_expedicao_rg": func_inativo.data_expedicao_rg.strftime("%Y-%m-%d") if func_inativo.data_expedicao_rg else "",
            "data_nasc": func_inativo.data_nasc.strftime("%Y-%m-%d") if func_inativo.data_nasc else "",
            "genero": func_inativo.genero or "",
            "estado_civil": func_inativo.estado_civil or "",
            "nacionalidade": func_inativo.nacionalidade or "BRASILEIRA",
            "mae": func_inativo.mae or "",
            "pai": func_inativo.pai or "",
            "escolaridade": func_inativo.escolaridade or "",
            "especialidade": func_inativo.especialidade or "",
            "telefone": func_inativo.telefone or "",
            "email": func_inativo.email or "",
            "cep": func_inativo.cep or "",
            "bairro": func_inativo.bairro or "",
            "cidade": func_inativo.cidade or "VALENÇA DO PIAUÍ",
            "uf": func_inativo.uf or "PI",
            "endereco": func_inativo.endereco or "",
            "pis": func_inativo.pis or "",
            "titulo_eleitor": func_inativo.titulo_eleitor or "",
            "zona_eleitoral": func_inativo.zona_eleitoral or "",
            "secao_eleitoral": func_inativo.secao_eleitoral or "",
            "is_pcd": "sim" if func_inativo.is_pcd else "nao",
            "tipo_deficiencia": func_inativo.tipo_deficiencia or "",
            "qtd_dependentes": func_inativo.qtd_dependentes or 0,
            "ctps": func_inativo.ctps or "",
            "cnh": func_inativo.cnh or "",
            "banco": func_inativo.banco or "",
            "agencia": func_inativo.agencia or "",
            "conta": func_inativo.conta or "",
            "tipo_conta": func_inativo.tipo_conta or "",
            "contato_emergencia_nome": func_inativo.contato_emergencia_nome or "",
            "contato_emergencia_tel": func_inativo.contato_emergencia_tel or "",
            "tipo_sanguineo": func_inativo.tipo_sanguineo or "",
            "funcao_id": func_inativo.funcao_id or "",
            "local_trabalho_id": func_inativo.local_trabalho_id or "",
            "tipo_vinculo": func_inativo.tipo_vinculo or "",
            "classe": func_inativo.classe or "",
            "contracheque": func_inativo.contracheque or "",
            "remuneracao": func_inativo.remuneracao or "",
            "jornada_trabalho": func_inativo.jornada_trabalho or "",
            "zona_moradia": func_inativo.zona_moradia or "URBANA",
            "povoado_comunidade": func_inativo.povoado_comunidade or "",
            "numero_portaria": func_inativo.numero_portaria or "",
            "data_portaria": func_inativo.data_portaria.strftime("%Y-%m-%d") if func_inativo.data_portaria else "",
            "tem_foto_3x4": bool(func_inativo.foto_3x4_b64),
            "lotacoes_pedagogicas": lots_agrupadas,
        }
    })


@app.route("/api/alterar_minha_senha", methods=["POST"])
@login_required
def api_alterar_minha_senha():
    try:
        data = request.get_json(silent=True) or request.form
        nova_senha = (data.get("nova_senha") or "").strip()
        ok_pwd, msg_pwd = security.validate_password_strength(nova_senha)
        if not ok_pwd:
            return jsonify({"success": False, "message": msg_pwd}), 400

        current_user.set_password(nova_senha)
        current_user.pergunta_troca_senha_exibida = True
        current_user.precisa_trocar_senha = False
        db.session.commit()
        registrar_log("REDEFINIU SENHA PROPRIA", current_user.username)
        return jsonify({"success": True, "message": "Senha alterada com sucesso!"})
    except Exception as e:
        db.session.rollback()
        return jsonify({"success": False, "message": str(e)}), 500


@app.route("/api/dispensar_troca_senha", methods=["POST"])
@login_required
def api_dispensar_troca_senha():
    try:
        current_user.pergunta_troca_senha_exibida = True
        db.session.commit()
        return jsonify({"success": True})
    except Exception as e:
        db.session.rollback()
        return jsonify({"success": False, "message": str(e)}), 500


@app.route("/api/varredura_duplicados")
@login_required
@security.require_permission("scan_duplicados", api=True)
def api_varredura_duplicados():
    funcionarios = security.scope_query(Funcionario.query, Funcionario, current_user).all()
    grupos_cpf = {}

    for f in funcionarios:
        cpf_clean = f.cpf_limpo or (re.sub(r"\D", "", f.cpf) if f.cpf else "")
        if len(cpf_clean) != 11:
            continue
        grupos_cpf.setdefault(cpf_clean, []).append(f)

    grupos_duplicados = []
    total_duplicados = 0

    for cpf_clean, lista in grupos_cpf.items():
        if len(lista) >= 2:
            lista_ordenada = sorted(lista, key=lambda x: (not x.validado, x.id))
            original = lista_ordenada[0]
            duplicados = lista_ordenada[1:]
            total_duplicados += len(duplicados)

            cpf_fmt = f"{cpf_clean[:3]}.{cpf_clean[3:6]}.{cpf_clean[6:9]}-{cpf_clean[9:]}"
            orig_dt = original.data_criacao.strftime("%d/%m/%Y") if original.data_criacao else "N/D"

            duplicados_data = []
            for dup in duplicados:
                dup_dt = dup.data_criacao.strftime("%d/%m/%Y") if dup.data_criacao else "N/D"
                duplicados_data.append({
                    "id": dup.id,
                    "nome": dup.nome,
                    "cpf": dup.cpf or cpf_fmt,
                    "data_criacao": dup_dt,
                    "num_vinculo": dup.num_vinculo or "N/D",
                    "tipo_vinculo": dup.tipo_vinculo or "N/D",
                    "secretaria": dup.lotacao or (dup.secretaria.nome if dup.secretaria else "N/D"),
                    "local": dup.local_trabalho.nome if dup.local_trabalho else "N/D",
                    "funcao": dup.funcao.nome if dup.funcao else "N/D",
                    "validado": dup.validado,
                    "ativo": dup.ativo
                })

            grupos_duplicados.append({
                "cpf_clean": cpf_clean,
                "cpf_formatado": cpf_fmt,
                "total_no_grupo": len(lista),
                "original": {
                    "id": original.id,
                    "nome": original.nome,
                    "cpf": original.cpf or cpf_fmt,
                    "data_criacao": orig_dt,
                    "num_vinculo": original.num_vinculo or "N/D",
                    "tipo_vinculo": original.tipo_vinculo or "N/D",
                    "secretaria": original.lotacao or (original.secretaria.nome if original.secretaria else "N/D"),
                    "local": original.local_trabalho.nome if original.local_trabalho else "N/D",
                    "funcao": original.funcao.nome if original.funcao else "N/D",
                    "validado": original.validado,
                    "ativo": original.ativo
                },
                "duplicados": duplicados_data
            })

    return jsonify({
        "success": True,
        "total_grupos": len(grupos_duplicados),
        "total_duplicados": total_duplicados,
        "grupos": grupos_duplicados
    })


@app.route("/api/excluir_duplicado/<int:func_id>", methods=["POST"])
@login_required
@security.require_permission("delete_permanently", api=True)
def api_excluir_duplicado(func_id):
    ficha = db.session.get(Funcionario, func_id)
    if not ficha:
        return jsonify({"success": False, "message": "Registro não encontrado."}), 404

    try:
        nome_servidor = ficha.nome
        cpf_servidor = ficha.cpf or "N/D"
        sec_id = ficha.secretaria_id

        HistoricoLotacao.query.filter_by(funcionario_id=func_id).delete()
        RegistroPonto.query.filter_by(funcionario_id=func_id).delete()

        db.session.delete(ficha)
        db.session.commit()

        registrar_log("EXCLUIU CADASTRO DUPLICADO", f"{nome_servidor} (CPF: {cpf_servidor}, ID #{func_id})", secretaria_id=sec_id)
        return jsonify({
            "success": True,
            "message": f"Cadastro duplicado #{func_id} de {nome_servidor} foi excluído permanentemente. O registro original foi mantido seguro."
        })
    except Exception as e:
        db.session.rollback()
        return jsonify({"success": False, "message": f"Erro ao excluir duplicado: {str(e)}"}), 500


@app.route("/admin/editar_secretaria", methods=["POST"])
@login_required
@security.require_permission("manage_secretarias")
def editar_secretaria():
    sec_id = request.form.get("secretaria_id", type=int)
    sec = db.session.get(Secretaria, sec_id) if sec_id else None
    if not sec:
        flash("Secretaria não encontrada.", "error")
        return redirect(url_for("admin_dashboard", tab="config"))

    nome = (request.form.get("nome") or sec.nome).strip().upper()
    if nome and nome != sec.nome and Secretaria.query.filter(Secretaria.nome == nome, Secretaria.id != sec.id).first():
        flash("Já existe outra secretaria com este nome.", "error")
        return redirect(url_for("admin_dashboard", tab="config"))

    sec.nome = nome
    sec.sigla = (request.form.get("sigla") or "").strip().upper() or None
    sec.cnpj = (request.form.get("cnpj") or "").strip() or None
    sec.endereco = (request.form.get("endereco") or "").strip() or None
    sec.telefone = (request.form.get("telefone") or "").strip() or None
    sec.email = (request.form.get("email") or "").strip() or None
    sec.secretario_nome = (request.form.get("secretario_nome") or "").strip().upper() or None
    sec.secretario_cargo = (request.form.get("secretario_cargo") or "").strip() or None
    sec.secretario_cpf = (request.form.get("secretario_cpf") or "").strip() or None
    sec.secretario_portaria = (request.form.get("secretario_portaria") or "").strip() or None
    sec.teto_comissionados = request.form.get("teto_comissionados", type=int) or 0
    sec.teto_folha_mensal = security.parse_remuneracao_float(request.form.get("teto_folha_mensal"))
    sec.ativa = request.form.get("ativa", "1") in ("1", "true", "on", "sim")

    db.session.commit()
    registrar_log("EDITOU SECRETARIA", f"{sec.nome} ({sec.sigla or '-'})", secretaria_id=sec.id)
    flash(f"Perfil institucional de '{sec.nome}' atualizado com sucesso!", "success")
    return redirect(url_for("admin_dashboard", tab="config"))


@app.route("/admin/editar_local", methods=["POST"])
@login_required
@security.require_permission("manage_locais")
def editar_local():
    id_local = request.form.get("id_local")
    local = db.session.get(LocalTrabalho, id_local)

    if local:
        if not security.can_access_record(current_user, local):
            registrar_violacao_acesso(f"Editar local_id={id_local}")
            flash("Acesso negado: local pertence a outra secretaria.", "error")
            return redirect(url_for("admin_dashboard", tab="config"))

        local.nome = request.form.get("nome_local")
        lat = request.form.get("latitude")
        lng = request.form.get("longitude")
        raio = request.form.get("raio_permitido")
        tipo_unidade = (request.form.get("tipo_unidade") or local.tipo_unidade or "UNIDADE").strip().upper()

        if security.has_global_scope(current_user) and request.form.get("secretaria_id"):
            local.secretaria_id = request.form.get("secretaria_id", type=int)

        local.tipo_unidade = tipo_unidade
        local.latitude = float(lat) if lat and lat.strip() else None
        local.longitude = float(lng) if lng and lng.strip() else None
        local.raio_permitido = int(raio) if raio and raio.strip() else 50

        if "anos_ofertados_present" in request.form:
            sec_loc_edit = db.session.get(Secretaria, local.secretaria_id) if local.secretaria_id else None
            if educacao_indicadores_service.eh_secretaria_educacao(sec_loc_edit) or tipo_unidade == "ESCOLA":
                local.anos_ofertados = educacao_indicadores_service.serializar_anos_ofertados(
                    request.form.getlist("anos_ofertados")
                )
            else:
                local.anos_ofertados = None

        db.session.commit()
        registrar_log("EDITOU LOCAL", local.nome, secretaria_id=local.secretaria_id)
        flash("Configurações do local atualizadas!", "success")
        return redirect(url_for("admin_dashboard", tab="config", sec_cfg=local.secretaria_id or ""))

    return redirect(url_for("admin_dashboard", tab="config"))


@app.route("/admin/reconhecimento_facial")
@login_required
@security.require_permission("manage_biometria")
def reconhecimento_facial():
    funcionarios = security.scope_query(
        Funcionario.query, Funcionario, current_user
    ).order_by(Funcionario.nome).all()
    desc_counts = {}
    fotos_ref = {}
    pendentes_otimizacao = 0
    total_otimizados = 0
    total_com_foto = 0
    for f in funcionarios:
        qtd = len(_parse_face_descriptors(f.face_descriptor))
        desc_counts[f.id] = qtd
        foto = _obter_foto_referencia_servidor(f)
        if foto:
            fotos_ref[f.id] = foto
            total_com_foto += 1
        if qtd > 0:
            total_otimizados += 1
        elif foto:
            pendentes_otimizacao += 1
    return render_template(
        "reconhecimento_facial.html",
        lista_funcionarios=funcionarios,
        desc_counts=desc_counts,
        fotos_ref=fotos_ref,
        total_com_foto=total_com_foto,
        total_otimizados=total_otimizados,
        pendentes_otimizacao=pendentes_otimizacao,
    )


@app.route("/admin/cargos_total")
@login_required
@security.require_permission("view_admin_panel")
def cargos_total():
    funcionarios = security.scope_query(
        Funcionario.query.filter((Funcionario.ativo == True) | (Funcionario.ativo.is_(None))),
        Funcionario,
        current_user,
    ).all()

    stats_cargos = {}
    for f in funcionarios:
        nome_cargo = f.funcao.nome if f.funcao else "SEM CARGO"
        if nome_cargo not in stats_cargos:
            stats_cargos[nome_cargo] = {"total": 0, "servidores": []}

        stats_cargos[nome_cargo]["total"] += 1
        stats_cargos[nome_cargo]["servidores"].append(
            {
                "nome": f.nome,
                "cpf": f.cpf,
                "local": f.local_trabalho.nome if f.local_trabalho else "NÃO DEFINIDO",
                "vinculo": f.tipo_vinculo,
            }
        )

    stats_cargos = dict(sorted(stats_cargos.items()))

    return render_template("cargos_total.html", stats_cargos=stats_cargos)


@app.route("/excluir_ficha/<int:id>", methods=["GET", "POST"])
@login_required
@security.require_permission("delete_permanently")
def excluir_ficha(id):
    ficha = db.session.get(Funcionario, id)
    if ficha:
        nome = ficha.nome
        sec_id = ficha.secretaria_id
        HistoricoLotacao.query.filter_by(funcionario_id=id).delete()
        db.session.delete(ficha)
        db.session.commit()
        registrar_log("EXCLUIU FICHA", nome, nivel="WARN", secretaria_id=sec_id)
        flash("Ficha excluída.", "success")
    return redirect(url_for("sistema"))


@app.route("/admin/update_user", methods=["POST"])
@login_required
@security.require_permission("manage_users")
def update_user():
    user_id = request.form.get("user_id")
    u = db.session.get(User, user_id)

    if u:
        if security.normalize_role(u) == "super_admin" and not security.is_super_admin(current_user):
            flash("Acesso negado: apenas Super Admin (TI) pode editar contas Super Admin.", "error")
            return redirect(url_for("admin_dashboard", tab="config"))

        new_username = (request.form.get("username") or "").strip()
        if new_username and new_username != u.username:
            if User.query.filter_by(username=new_username).first():
                flash("Nome de usuário já existe!", "error")
                return redirect(url_for("admin_dashboard", tab="config"))
            u.username = new_username

        new_password = request.form.get("password") or ""
        if new_password:
            ok_pwd, msg_pwd = security.validate_password_strength(new_password)
            if not ok_pwd:
                flash(f"Senha fraca: {msg_pwd}", "error")
                return redirect(url_for("admin_dashboard", tab="config"))
            u.set_password(new_password)
            u.pergunta_troca_senha_exibida = False

        if request.form.get("nome_completo") is not None:
            u.nome_completo = (request.form.get("nome_completo") or "").strip().upper() or None
        if request.form.get("email") is not None:
            u.email = (request.form.get("email") or "").strip() or None

        sec_id = request.form.get("secretaria_id", type=int)
        local_id = request.form.get("local_trabalho_id", type=int)
        role = (request.form.get("role") or "").strip()

        if role:
            norm_role = security.LEGACY_ROLE_MAP.get(role, role)
            if norm_role == "super_admin" and not security.is_super_admin(current_user):
                flash("Acesso negado: apenas Super Admin (TI) pode atribuir nível Super Admin.", "error")
                return redirect(url_for("admin_dashboard", tab="config"))
            if norm_role in security.ROLE_METADATA:
                u.role = norm_role
                u.is_admin = norm_role == "super_admin"
                if norm_role in ("super_admin", "prefeito", "estrategia_eleitoral"):
                    u.secretaria_id = sec_id or None
                    u.local_trabalho_id = None
                else:
                    if sec_id:
                        u.secretaria_id = sec_id
                    u.local_trabalho_id = None
        elif sec_id:
            u.secretaria_id = sec_id

        if "ativo" in request.form and u.username != "admin":
            u.ativo = request.form.get("ativo") in ("1", "true", "on", "sim")

        db.session.commit()
        registrar_log("EDITOU USUÁRIO", f"{u.username} [{u.normalized_role}]", secretaria_id=u.secretaria_id)
        flash("Usuário atualizado com sucesso!", "success")

    return redirect(url_for("admin_dashboard", tab="config"))


@app.route("/admin/desbloquear_usuario/<int:user_id>", methods=["POST"])
@login_required
@security.require_permission("manage_users")
def desbloquear_usuario(user_id):
    u = db.session.get(User, user_id)
    if u:
        u.tentativas_falhas = 0
        u.bloqueado_ate = None
        u.ativo = True
        db.session.commit()
        registrar_log("DESBLOQUEOU USUÁRIO", u.username, nivel="SECURITY", secretaria_id=u.secretaria_id)
        flash(f"Conta de '{u.username}' desbloqueada e ativada.", "success")
    return redirect(url_for("admin_dashboard", tab="config"))


@app.route("/admin/delete_user/<int:user_id>", methods=["GET", "POST"])
@login_required
@security.require_permission("delete_permanently")
def delete_user(user_id):
    u = db.session.get(User, user_id)
    if u and u.username != "admin" and u.id != current_user.id:
        nome_u = u.username
        db.session.delete(u)
        db.session.commit()
        registrar_log("EXCLUIU USUÁRIO", nome_u, nivel="WARN")
        flash("Usuário excluído.", "success")
    return redirect(url_for("admin_dashboard", tab="config"))


@app.route("/admin/delete_secretaria/<int:sec_id>", methods=["GET", "POST"])
@login_required
@security.require_permission("delete_permanently")
def delete_secretaria(sec_id):
    if (
        User.query.filter_by(secretaria_id=sec_id).first()
        or Funcionario.query.filter_by(secretaria_id=sec_id).first()
        or LocalTrabalho.query.filter_by(secretaria_id=sec_id).first()
    ):
        flash("Erro: Existem usuários, servidores ou locais vinculados a esta secretaria.", "error")
    else:
        s = db.session.get(Secretaria, sec_id)
        if s:
            nome_s = s.nome
            db.session.delete(s)
            db.session.commit()
            registrar_log("EXCLUIU SECRETARIA", nome_s, nivel="WARN")
            flash("Secretaria excluída.", "success")
    return redirect(url_for("admin_dashboard", tab="config"))


@app.route("/admin/editar_funcao", methods=["POST"])
@login_required
@security.require_permission("manage_funcoes")
def editar_funcao():
    id_funcao = request.form.get("id_funcao")
    novo_nome = request.form.get("nome_funcao", "").strip().upper()

    if not id_funcao or not novo_nome:
        flash("Erro: Nome da função é obrigatório.", "error")
        return redirect(url_for("admin_dashboard") + "?tab=config")

    funcao = db.session.get(Funcao, int(id_funcao))
    if not funcao:
        flash("Erro: Função não encontrada.", "error")
        return redirect(url_for("admin_dashboard", tab="config"))

    is_global = security.has_global_scope(current_user)
    if not is_global and funcao.secretaria_id != current_user.secretaria_id:
        registrar_violacao_acesso(f"Editar funcao_id={id_funcao} de outra secretaria")
        flash("Acesso negado: esta função pertence a outra secretaria.", "error")
        return redirect(url_for("admin_dashboard", tab="config"))

    funcoes_protegidas = [
        "PROFISSIONAL DE APOIO ESCOLAR (CUIDADOR)",
        "PROFISSIONAL DE APOIO / CUIDADOR",
        "PROFISSIONAL DE APOIO (CUIDADOR)",
    ]

    if funcao.nome in funcoes_protegidas or novo_nome in funcoes_protegidas:
        flash(
            "Erro: A função 'PROFISSIONAL DE APOIO ESCOLAR (CUIDADOR)' é protegida do sistema e não pode ser alterada.",
            "error",
        )
        return redirect(url_for("admin_dashboard", tab="config", sec_cfg=funcao.secretaria_id or ""))

    nova_compartilhada = bool(request.form.get("compartilhada") == "1") if is_global else bool(funcao.compartilhada)
    if is_global:
        if nova_compartilhada:
            nova_sec_id = None
        else:
            nova_sec_id = request.form.get("secretaria_id", type=int) or funcao.secretaria_id
    else:
        nova_sec_id = current_user.secretaria_id

    dup_q = Funcao.query.filter(func.upper(Funcao.nome) == novo_nome, Funcao.id != funcao.id)
    if nova_sec_id is None:
        dup_q = dup_q.filter(Funcao.secretaria_id.is_(None))
    else:
        dup_q = dup_q.filter(Funcao.secretaria_id == nova_sec_id)

    if dup_q.first():
        flash("Erro: Já existe outra função com esse nome nesta secretaria.", "error")
        return redirect(url_for("admin_dashboard", tab="config", sec_cfg=nova_sec_id or ""))

    nome_antigo = funcao.nome
    funcao.nome = novo_nome
    funcao.secretaria_id = nova_sec_id
    funcao.compartilhada = nova_compartilhada
    db.session.commit()
    registrar_log("EDITOU FUNCAO", f"{nome_antigo} -> {novo_nome}", secretaria_id=nova_sec_id)
    flash(f"Função '{nome_antigo}' atualizada para '{novo_nome}' com sucesso!", "success")

    return redirect(url_for("admin_dashboard", tab="config", sec_cfg=nova_sec_id or ""))


@app.route("/admin/delete_funcao/<int:id>", methods=["GET", "POST"])
@login_required
@security.require_permission("delete_permanently")
def delete_funcao(id):
    f = db.session.get(Funcao, id)
    funcoes_protegidas = [
        "PROFISSIONAL DE APOIO ESCOLAR (CUIDADOR)",
        "PROFISSIONAL DE APOIO / CUIDADOR",
        "PROFISSIONAL DE APOIO (CUIDADOR)",
    ]
    if f and f.nome in funcoes_protegidas:
        flash("Erro: Esta função é protegida pelo sistema e não pode ser excluída.", "error")
        return redirect(url_for("admin_dashboard") + "?tab=config")

    if Funcionario.query.filter_by(funcao_id=id).first():
        flash("Erro: Existem funcionários com esta função.", "error")
    else:
        if f:
            db.session.delete(f)
            db.session.commit()
            flash("Função excluída.", "success")
    return redirect(url_for("admin_dashboard") + "?tab=config")


@app.route("/admin/delete_local/<int:id>", methods=["GET", "POST"])
@login_required
@security.require_permission("delete_permanently")
def delete_local(id):
    l = db.session.get(LocalTrabalho, id)
    if l and not security.can_access_record(current_user, l):
        registrar_violacao_acesso(f"Excluir local_id={id}")
        flash("Acesso negado: local pertence a outra secretaria.", "error")
        return redirect(url_for("admin_dashboard") + "?tab=config")
    if Funcionario.query.filter_by(local_trabalho_id=id).first():
        flash("Erro: Existem funcionários neste local.", "error")
    else:
        if l:
            db.session.delete(l)
            db.session.commit()
            flash("Local de trabalho excluído.", "success")
    return redirect(url_for("admin_dashboard") + "?tab=config")


@app.route("/admin/delete_padrinho/<int:id>", methods=["GET", "POST"])
@login_required
@security.require_permission("delete_permanently")
def delete_padrinho(id):
    if Funcionario.query.filter_by(padrinho_id=id).first():
        flash("Erro: Existem funcionários indicados por este padrinho.", "error")
    else:
        p = db.session.get(Padrinho, id)
        if p:
            db.session.delete(p)
            db.session.commit()
            flash("Padrinho/Indicador excluído.", "success")
    return redirect(url_for("admin_dashboard") + "?tab=config")


@app.route("/exportar_excel")
@login_required
@security.require_permission("export_rh")
def exportar_excel():
    is_global = security.has_global_scope(current_user)
    filtro_secretaria = request.args.get("secretaria_id") if is_global else None
    filtro_vinculo = request.args.get("tipo_vinculo")
    filtro_indicacao = request.args.get("padrinho_id") if security.has_permission(current_user, "view_padrinhos") else None
    filtro_funcao = request.args.get("funcao_id")
    filtro_local = request.args.get("local_trabalho_id")

    query = security.scope_query(
        Funcionario.query.filter((Funcionario.ativo == True) | (Funcionario.ativo.is_(None))),
        Funcionario,
        current_user,
    )
    if filtro_secretaria:
        query = query.filter_by(secretaria_id=filtro_secretaria)
    if filtro_vinculo:
        query = query.filter_by(tipo_vinculo=filtro_vinculo)
    if filtro_indicacao:
        query = query.filter_by(padrinho_id=filtro_indicacao)
    if filtro_funcao:
        query = query.filter_by(funcao_id=filtro_funcao)
    if filtro_local:
        query = query.filter_by(local_trabalho_id=filtro_local)

    funcionarios = query.order_by(Funcionario.nome).all()

    # 4. Preparação do CSV
    output = io.StringIO()
    writer = csv.writer(output, delimiter=";")

    # Cabeçalho organizado para o Gestoor 360º com TODOS os novos campos
    header = [
        "Nº VÍNCULO",
        "NOME",
        "CPF",
        "RG",
        "ÓRGÃO EMISSOR",
        "DATA NASCIMENTO",
        "GÊNERO",
        "NOME DA MÃE",
        "NOME DO PAI",
        "EMAIL",
        "TELEFONE",
        "ESTADO CIVIL",
        "NACIONALIDADE",
        "ESCOLARIDADE",
        "ESPECIALIDADE",
        "PIS",
        "TÍTULO ELEITOR",
        "CTPS",
        "CNH",
        "DEPENDENTES",
        "PCD",
        "DEFICIÊNCIA",
        "TIPO SANGUÍNEO",
        "CONTATO EMERGÊNCIA",
        "TEL EMERGÊNCIA",
        "CEP",
        "ENDEREÇO",
        "BAIRRO",
        "CIDADE",
        "UF",
        "VÍNCULO",
        "LOCAL",
        "CLASSE",
        "Nº CONTRA CHEQUE",
        "FUNÇÃO",
        "LOTAÇÃO",
        "JORNADA",
        "REMUNERAÇÃO",
        "DADOS BANCÁRIOS",
        "DATA INÍCIO",
        "DATA TÉRMINO",
    ]
    writer.writerow(header)

    # 5. Preenchimento dos dados corrigindo os nomes das colunas do banco
    for f in funcionarios:
        # Formatação de dados bancários em uma única célula
        banco_info = f"Bco: {f.banco or ''}, Ag: {f.agencia or ''}, Cta: {f.conta or ''} ({f.tipo_conta or ''})"
        
        # Tratamento do campo PCD para o Excel
        pcd_info = "SIM" if f.is_pcd else "NÃO"

        writer.writerow(
            [
                f.num_vinculo,  # num_vinculo corrigido
                f.nome,
                f.cpf,
                f.rg,
                f.orgao_emissor_rg,
                (f.data_nasc.strftime("%d/%m/%Y") if f.data_nasc else ""),  # data_nasc corrigido
                f.genero,
                f.mae,  # mae corrigido
                f.pai,
                f.email,
                f.telefone,
                f.estado_civil,
                f.nacionalidade,
                f.escolaridade,
                (f.especialidade or ""),
                f.pis,  # pis corrigido
                f.titulo_eleitor,
                f.ctps,
                f.cnh,
                f.qtd_dependentes,
                pcd_info,
                f.tipo_deficiencia,
                f.tipo_sanguineo,
                f.contato_emergencia_nome,
                f.contato_emergencia_tel,
                f.cep,
                f.endereco,
                f.bairro,
                f.cidade,
                f.uf,
                f.tipo_vinculo,
                f.local_trabalho.nome if f.local_trabalho else "",
                f.classe,
                f.contracheque,
                f.funcao.nome if f.funcao else "",
                f.lotacao,
                f.jornada_trabalho,
                f.remuneracao,
                banco_info,
                (f.dt_inicio.strftime("%d/%m/%Y") if f.dt_inicio else ""),  # dt_inicio corrigido
                (f.dt_termino.strftime("%d/%m/%Y") if f.dt_termino else ""),  # dt_termino corrigido
            ]
        )

    # 6. Finalização e Log
    output.seek(0)
    registrar_log(
        "EXPORTOU DADOS", f"Relatório completo ({len(funcionarios)} registros)"
    )

    # Retorno com utf-8-sig para compatibilidade com Excel no Windows
    return Response(
        output.getvalue().encode("utf-8-sig"),
        mimetype="text/csv",
        headers={
            "Content-Disposition": "attachment;filename=exportacao_servidores_completa.csv"
        },
    )


def gerar_proximo_vinculo():
    """Gera o próximo número de vínculo no formato NUMERO/ANO."""
    ano_atual = datetime.now().year
    # Busca todos os vínculos do ano atual para processar em memória
    vinculos_ano = (
        db.session.query(Funcionario.num_vinculo)
        .filter(Funcionario.num_vinculo.like(f"%/{ano_atual}"))
        .all()
    )
    max_num = 0
    for v_tuple in vinculos_ano:
        v_str = v_tuple[0]
        if v_str and "/" in v_str:
            try:
                num_parte = int(v_str.split("/")[0])
                if num_parte > max_num:
                    max_num = num_parte
            except (ValueError, IndexError):
                continue  # Ignora formatos inválidos
    proximo_numero = max_num + 1
    return f"{proximo_numero}/{ano_atual}"


@app.route("/sistema", methods=["GET", "POST"])
@login_required
@security.require_permission("view_rh")
def sistema():
    is_global = security.has_global_scope(current_user)
    can_write = security.has_permission(current_user, "write_rh")

    secretarias_opcoes = (
        Secretaria.query.order_by(Secretaria.nome).all()
        if is_global
        else []
    )
    if is_global:
        funcoes_opcoes = Funcao.query.order_by(Funcao.nome).all()
        locais_opcoes = LocalTrabalho.query.order_by(LocalTrabalho.nome).all()
    else:
        funcoes_opcoes = obter_funcoes_da_secretaria(current_user.secretaria_id)
        locais_opcoes = obter_locais_da_secretaria(current_user.secretaria_id)
    padrinhos_opcoes = Padrinho.query.order_by(Padrinho.nome).all()

    nome_secretaria_atual = (
        current_user.secretaria.nome if current_user.secretaria else "Sem Secretaria"
    )
    if is_global:
        nome_secretaria_atual = f"{current_user.role_label.upper()} (VISÃO GLOBAL)"

    if request.method == "POST":
        if not can_write:
            registrar_violacao_acesso("POST /sistema sem permissao write_rh")
            flash("Acesso negado: seu perfil é somente leitura para fichas cadastrais.", "error")
            return redirect(url_for("sistema"))

        is_indicacao = True if request.form.get("foi_indicacao") == "sim" else False
        padrinho_id = (
            request.form.get("padrinho_id")
            if is_indicacao and request.form.get("padrinho_id")
            else None
        )

        # LÓGICA DE SECRETARIA (FORÇA ISOLAMENTO PARA NÃO-GLOBAIS)
        if is_global:
            sec_id = request.form.get("secretaria_id")
            if not sec_id:
                flash("Selecione a Secretaria!", "error")
                return redirect(url_for("sistema"))
            sec_obj = db.session.get(Secretaria, int(sec_id))
            if not sec_obj:
                flash("Secretaria inválida!", "error")
                return redirect(url_for("sistema"))
            lotacao_texto = sec_obj.nome
        else:
            if not current_user.secretaria_id:
                flash("Seu usuário não possui Secretaria vinculada. Contate o Master TI.", "error")
                return redirect(url_for("sistema"))
            sec_id = current_user.secretaria_id
            lotacao_texto = (
                current_user.secretaria.nome
                if current_user.secretaria
                else "ADMINISTRAÇÃO"
            )

        # Valida se local_trabalho_id e funcao_id pertencem à secretaria escolhida
        local_id_form = request.form.get("local_trabalho_id") or None
        if local_id_form:
            loc_check = db.session.get(LocalTrabalho, int(local_id_form))
            if loc_check and loc_check.secretaria_id and int(loc_check.secretaria_id) != int(sec_id):
                registrar_violacao_acesso(f"Tentou vincular servidor a local_id={local_id_form} de outra secretaria")
                flash("Acesso negado: o local de trabalho selecionado não pertence à secretaria informada.", "error")
                return redirect(url_for("sistema"))

        funcao_id_form = request.form.get("funcao_id") or None
        if funcao_id_form:
            fn_check = db.session.get(Funcao, int(funcao_id_form))
            if (
                fn_check
                and fn_check.secretaria_id
                and not getattr(fn_check, "compartilhada", False)
                and int(fn_check.secretaria_id) != int(sec_id)
            ):
                registrar_violacao_acesso(f"Tentou vincular servidor a funcao_id={funcao_id_form} de outra secretaria")
                flash("Acesso negado: a função selecionada pertence a outra secretaria.", "error")
                return redirect(url_for("sistema"))

        cpf_raw_form = request.form.get("cpf") or ""
        cpf_normalizado = normalizar_cpf(cpf_raw_form)
        remuneracao_raw = request.form.get("remuneracao") or ""

        dados_form = {
            "nome": (request.form.get("nome") or "").strip().upper(),
            "num_vinculo": request.form.get("num_vinculo"),
            "cpf": cpf_raw_form.strip(),
            "cpf_limpo": cpf_normalizado or None,
            "rg": request.form.get("rg"),
            "data_expedicao_rg": parse_date(request.form.get("data_expedicao_rg")),
            "data_nasc": parse_date(request.form.get("data_nasc")),
            "pis": request.form.get("pis"),
            "titulo_eleitor": request.form.get("titulo_eleitor"),
            "zona_eleitoral": request.form.get("zona_eleitoral"),
            "secao_eleitoral": request.form.get("secao_eleitoral"),
            "mae": (request.form.get("mae") or "").upper(),
            "nacionalidade": request.form.get("nacionalidade"),
            "estado_civil": request.form.get("estado_civil"),
            "telefone": request.form.get("telefone"),
            "email": request.form.get("email"),
            "endereco": (request.form.get("endereco") or "").upper(),
            "funcao_id": request.form.get("funcao_id") or None,
            "local_trabalho_id": local_id_form,
            "tipo_vinculo": request.form.get("tipo_vinculo"),
            "classe": request.form.get("classe"),
            "contracheque": request.form.get("contracheque"),
            "remuneracao": remuneracao_raw,
            "remuneracao_valor": security.parse_remuneracao_float(remuneracao_raw),
            "jornada_trabalho": request.form.get("jornada_trabalho"),
            "dt_inicio": parse_date(request.form.get("dt_inicio")),
            "dt_termino": parse_date(request.form.get("dt_termino")),
            "banco": request.form.get("banco"),
            "agencia": request.form.get("agencia"),
            "conta": request.form.get("conta"),
            "tipo_conta": request.form.get("tipo_conta"),
            "foi_indicacao": is_indicacao,
            "padrinho_id": padrinho_id,
            "secretaria_id": int(sec_id),
            "lotacao": lotacao_texto,
            "crianca_assistida": (
                request.form.get("crianca_assistida").strip().upper()
                if request.form.get("crianca_assistida")
                and request.form.get("crianca_assistida").strip()
                else None
            ),
            "pai": request.form.get("pai").upper() if request.form.get("pai") else None,
            "orgao_emissor_rg": request.form.get("orgao_emissor_rg").upper() if request.form.get("orgao_emissor_rg") else None,
            "genero": request.form.get("genero"),
            "escolaridade": request.form.get("escolaridade"),
            "especialidade": (
                request.form.get("especialidade").strip().upper()
                if request.form.get("especialidade") and request.form.get("especialidade").strip()
                else None
            ),
            "cep": request.form.get("cep"),
            "bairro": request.form.get("bairro").upper() if request.form.get("bairro") else None,
            "cidade": request.form.get("cidade").upper() if request.form.get("cidade") else "VALENÇA DO PIAUÍ",
            "uf": request.form.get("uf").upper() if request.form.get("uf") else "PI",
            "is_pcd": True if request.form.get("is_pcd") == "sim" else False,
            "tipo_deficiencia": request.form.get("tipo_deficiencia").upper() if request.form.get("tipo_deficiencia") else None,
            "qtd_dependentes": int(request.form.get("qtd_dependentes")) if request.form.get("qtd_dependentes") and request.form.get("qtd_dependentes").isdigit() else 0,
            "ctps": request.form.get("ctps"),
            "cnh": request.form.get("cnh"),
            "contato_emergencia_nome": request.form.get("contato_emergencia_nome").upper() if request.form.get("contato_emergencia_nome") else None,
            "contato_emergencia_tel": request.form.get("contato_emergencia_tel"),
            "tipo_sanguineo": request.form.get("tipo_sanguineo"),
            "numero_portaria": (request.form.get("numero_portaria") or "").strip().upper() or None,
            "data_portaria": parse_date(request.form.get("data_portaria")),
            "zona_moradia": (request.form.get("zona_moradia") or "URBANA").strip().upper(),
            "povoado_comunidade": (request.form.get("povoado_comunidade") or "").strip().upper() or None,
            "gratificacao_valor": security.parse_remuneracao_float(request.form.get("gratificacao_valor")),
            "ano_exercicio_atual": request.form.get("ano_exercicio_atual", type=int) or datetime.now().year,
        }

        foto_3x4_raw = request.form.get("foto_3x4_b64")
        remover_foto_3x4 = request.form.get("remover_foto_3x4") == "1"
        if foto_3x4_raw and foto_3x4_raw.strip():
            ok_foto, foto_limpa, msg_foto = ficha_service.validar_foto_3x4_b64(foto_3x4_raw)
            if not ok_foto:
                flash(msg_foto, "error")
                return redirect(url_for("sistema"))
            dados_form["foto_3x4_b64"] = foto_limpa
        elif remover_foto_3x4:
            dados_form["foto_3x4_b64"] = None

        if not dados_form.get("dt_inicio"):
            flash("Data de Início é obrigatória!", "error")
            return redirect(url_for("sistema"))

        if not dados_form.get("cpf"):
            flash("O CPF é obrigatório!", "error")
            return redirect(url_for("sistema"))

        if not dados_form.get("titulo_eleitor") or not str(dados_form.get("titulo_eleitor")).strip():
            flash("O Título de Eleitor é obrigatório!", "error")
            return redirect(url_for("sistema"))

        if not dados_form.get("zona_eleitoral") or not str(dados_form.get("zona_eleitoral")).strip():
            flash("A Zona Eleitoral é obrigatória!", "error")
            return redirect(url_for("sistema"))

        if not dados_form.get("secao_eleitoral") or not str(dados_form.get("secao_eleitoral")).strip():
            flash("A Seção Eleitoral é obrigatória!", "error")
            return redirect(url_for("sistema"))

        if not dados_form.get("escolaridade") or not dados_form.get("escolaridade").strip():
            flash("O Grau de Escolaridade é obrigatório!", "error")
            return redirect(url_for("sistema"))

        if (dados_form.get("tipo_vinculo") or "").strip().upper() == "PORTARIA":
            if not dados_form.get("numero_portaria") or not dados_form.get("data_portaria"):
                flash("Para vínculo por Portaria, informe o Número da Portaria e a Data da Publicação!", "error")
                return redirect(url_for("sistema"))

        dados_form["municipio_id"] = (
            sec_obj.municipio_id
            if is_global and sec_obj
            else (current_user.secretaria.municipio_id if current_user.secretaria else current_user.municipio_id)
        )

        func_id = request.form.get("id")

        if not func_id:
            dados_form["num_vinculo"] = gerar_proximo_vinculo()

        # Validação de CPF duplicado (indexada e respeitando sigilo entre secretarias!)
        cpf_duplicado = False
        if cpf_normalizado and len(cpf_normalizado) == 11:
            q_cpf = Funcionario.query.filter(
                (Funcionario.cpf_limpo == cpf_normalizado) | (Funcionario.cpf == dados_form["cpf"]),
                (Funcionario.ativo == True) | (Funcionario.ativo.is_(None)),
            )
            if func_id:
                q_cpf = q_cpf.filter(Funcionario.id != int(func_id))
            encontrados_cpf = q_cpf.all()

            mesma_sec = [f for f in encontrados_cpf if int(f.secretaria_id) == int(sec_id)]
            outra_sec = [f for f in encontrados_cpf if int(f.secretaria_id) != int(sec_id)]

            if mesma_sec:
                nomes_duplicados = [
                    f"{f.nome} (Vínculo {f.num_vinculo or f.id})" for f in mesma_sec
                ]
                flash(
                    f'⚠️ ATENÇÃO: Este CPF já possui ficha ATIVA nesta secretaria para: {", ".join(nomes_duplicados)}. Edite a ficha existente na aba "Histórico de Fichas" em vez de duplicar.',
                    "error",
                )
                return redirect(url_for("sistema"))
            elif outra_sec:
                cpf_duplicado = True
                # Alerta silencioso ao Gabinete/Prefeito sem vazar dados da outra pasta para o operador!
                outras_secs_nomes = ", ".join({f.secretaria.nome for f in outra_sec if f.secretaria})
                registrar_log(
                    "ALERTA_ACUMULO_CPF",
                    f"CPF {dados_form['cpf']} ({dados_form['nome']}) cadastrado em {lotacao_texto} mas já ativo em: {outras_secs_nomes}",
                    nivel="SECURITY",
                    secretaria_id=None,
                )
                if is_global:
                    flash(
                        f"⚠️ ALERTA DE ACÚMULO: Este CPF já possui vínculo ativo em outra secretaria ({outras_secs_nomes}).",
                        "error",
                    )
                else:
                    flash(
                        "⚠️ AVISO DE GOVERNANÇA: Este CPF já possui vínculo ativo em outro órgão do Município. Um alerta automático foi enviado à Administração/Gabinete.",
                        "error",
                    )

        def _salvar_lotacoes_pedagogicas_do_form(alvo_func):
            fn_obj = db.session.get(Funcao, int(alvo_func.funcao_id)) if alvo_func.funcao_id else None
            eh_prof = educacao_indicadores_service.eh_funcao_professor(fn_obj.nome if fn_obj else "")
            if not eh_prof:
                educacao_indicadores_service.sincronizar_lotacoes_professor(
                    db, ProfessorLotacaoPedagogica, LocalTrabalho, alvo_func, [], ano_letivo=alvo_func.ano_exercicio_atual
                )
                return

            payload_raw = (request.form.get("lotacoes_pedagogicas_json") or "").strip()
            lotacoes_payload = []
            if payload_raw:
                try:
                    parsed = json.loads(payload_raw)
                    if isinstance(parsed, list):
                        lotacoes_payload = parsed
                except Exception:
                    lotacoes_payload = []

            # Fallback para envio direto via checkboxes do formulário (caso não venha JSON)
            if not lotacoes_payload:
                anos_prin = request.form.getlist("prof_anos_principal")
                if anos_prin and alvo_func.local_trabalho_id:
                    lotacoes_payload.append(
                        {
                            "local_trabalho_id": int(alvo_func.local_trabalho_id),
                            "anos": anos_prin,
                            "disciplina": request.form.get("prof_disciplina_principal") or "POLIVALENTE / GERAL",
                            "turno": request.form.get("prof_turno_principal") or "",
                            "principal": True,
                        }
                    )

            educacao_indicadores_service.sincronizar_lotacoes_professor(
                db,
                ProfessorLotacaoPedagogica,
                LocalTrabalho,
                alvo_func,
                lotacoes_payload,
                ano_letivo=alvo_func.ano_exercicio_atual,
            )

        if func_id:
            funcionario = db.session.get(Funcionario, func_id)
            if not funcionario:
                flash("Servidor não encontrado.", "error")
                return redirect(url_for("sistema"))
            # BLOQUEIO ESTRITO ANTI-IDOR: impede editar ficha de outra secretaria!
            if not security.can_access_record(current_user, funcionario):
                registrar_violacao_acesso(f"Tentativa de editar funcionario_id={func_id} de outra secretaria")
                flash("Acesso negado: você não tem permissão para editar servidores de outra secretaria.", "error")
                return redirect(url_for("sistema"))

            estava_inativo = (funcionario.ativo is False)
            mudou_local = str(funcionario.local_trabalho_id) != str(dados_form["local_trabalho_id"])
            mudou_sec = str(funcionario.secretaria_id) != str(sec_id)
            mudou_funcao = str(funcionario.funcao_id) != str(dados_form["funcao_id"])

            if estava_inativo or mudou_local or mudou_sec or mudou_funcao:
                novo_local_obj = db.session.get(LocalTrabalho, dados_form["local_trabalho_id"]) if dados_form["local_trabalho_id"] else None
                historico = HistoricoLotacao(
                    funcionario_id=funcionario.id,
                    antiga_secretaria=(f"[REATIVAÇÃO] {funcionario.lotacao or ''}" if estava_inativo else funcionario.lotacao),
                    antigo_local=(funcionario.local_trabalho.nome if funcionario.local_trabalho else "N/A"),
                    antiga_funcao=(funcionario.funcao.nome if funcionario.funcao else "N/A"),
                    quem_mudou_id=current_user.id,
                )
                db.session.add(historico)
                if estava_inativo:
                    registrar_log(
                        "REATIVOU SERVIDOR",
                        f"{funcionario.nome} -> {novo_local_obj.nome if novo_local_obj else lotacao_texto}",
                        secretaria_id=int(sec_id),
                    )
                else:
                    registrar_log(
                        "MOVIMENTOU",
                        f"{funcionario.nome} -> {novo_local_obj.nome if novo_local_obj else 'N/A'}",
                        secretaria_id=int(sec_id),
                    )
            else:
                registrar_log("EDITOU", funcionario.nome, secretaria_id=int(sec_id))

            for key, value in dados_form.items():
                setattr(funcionario, key, value)
            # Garante que recontratação / reativação devolva o servidor à lista de fichas ativas!
            if estava_inativo:
                funcionario.ativo = True

            db.session.flush()
            _salvar_lotacoes_pedagogicas_do_form(funcionario)
            db.session.commit()
            if not cpf_duplicado:
                if estava_inativo:
                    flash("Servidor reativado com sucesso! A ficha voltou para o Histórico de Fichas ativas.", "success")
                else:
                    flash("Dados atualizados com sucesso!", "success")
        else:
            novo_func = Funcionario(**dados_form)
            novo_func.ativo = True
            novo_func.criado_por = current_user.id
            db.session.add(novo_func)
            db.session.flush()
            _salvar_lotacoes_pedagogicas_do_form(novo_func)
            db.session.commit()
            registrar_log("CRIOU FICHA", f"{novo_func.nome} ({lotacao_texto})", secretaria_id=int(sec_id))
            if not cpf_duplicado:
                flash("Ficha criada com sucesso!", "success")

        return redirect(url_for("sistema"))

    query = security.scope_query(
        Funcionario.query.filter((Funcionario.ativo == True) | (Funcionario.ativo.is_(None))),
        Funcionario,
        current_user,
    )
    lista_funcionarios = query.order_by(Funcionario.id.desc()).all()
    proximo_vinculo_form = gerar_proximo_vinculo()

    funcao_apoio = Funcao.query.filter(
        Funcao.nome.in_(
            [
                "PROFISSIONAL DE APOIO ESCOLAR (CUIDADOR)",
                "PROFISSIONAL DE APOIO / CUIDADOR",
            ]
        )
    ).first()
    funcao_apoio_id = funcao_apoio.id if funcao_apoio else None

    contratos_gerados_todos = security.scope_query(
        ContratoGerado.query, ContratoGerado, current_user
    ).all()
    mapa_contratos_gerados = {}
    for cg in contratos_gerados_todos:
        if cg.funcionario_id:
            mapa_contratos_gerados[f"id_{cg.funcionario_id}"] = cg.num_contrato
        if cg.contratado_cpf and cg.contratado_cpf.strip():
            mapa_contratos_gerados[f"cpf_{cg.contratado_cpf.strip()}"] = cg.num_contrato
        if cg.contratado_nome and cg.contratado_nome.strip():
            mapa_contratos_gerados[f"nome_{cg.contratado_nome.strip().upper()}"] = cg.num_contrato

    ged_counts_rows = (
        db.session.query(DocumentoServidor.funcionario_id, func.count(DocumentoServidor.id))
        .group_by(DocumentoServidor.funcionario_id)
        .all()
    )
    mapa_ged_counts = {fid: cnt for fid, cnt in ged_counts_rows}

    assinaturas_por_secretaria = {}
    secs_para_assin = secretarias_opcoes if is_global else ([current_user.secretaria] if current_user.secretaria else [])
    for s_ass in secs_para_assin:
        if s_ass:
            assinaturas_por_secretaria[str(s_ass.id)] = obter_assinatura_oficial_secretaria(s_ass.id)

    mapa_lotacoes_prof = educacao_indicadores_service.obter_mapa_lotacoes_professores(
        ProfessorLotacaoPedagogica,
        [f.id for f in lista_funcionarios],
    )

    return render_template(
        "sistema.html",
        nome_usuario=current_user.username,
        nome_secretaria=nome_secretaria_atual,
        lista_funcionarios=lista_funcionarios,
        secretarias_opcoes=secretarias_opcoes,
        funcoes_opcoes=funcoes_opcoes,
        locais_opcoes=locais_opcoes,
        padrinhos_opcoes=padrinhos_opcoes,
        is_admin=security.is_super_admin(current_user),
        role=current_user.normalized_role,
        proximo_vinculo_form=proximo_vinculo_form,
        funcao_apoio_id=funcao_apoio_id,
        mapa_contratos_gerados=mapa_contratos_gerados,
        ged_tipos=ficha_service.GED_TIPOS_DOCUMENTO,
        mapa_ged_counts=mapa_ged_counts,
        ano_atual_form=datetime.now().year,
        assinaturas_por_secretaria=assinaturas_por_secretaria,
        mapa_lotacoes_prof=mapa_lotacoes_prof,
        disciplinas_padrao=educacao_indicadores_service.DISCIPLINAS_PADRAO,
        turnos_padrao=educacao_indicadores_service.TURNOS_PADRAO,
    )


def create_admin():
    with app.app_context():
        db.create_all()
        user = User.query.filter_by(username="admin").first()
        if not user:
            sec_adm = Secretaria.query.filter_by(nome="PREFEITURA MUNICIPAL").first()
            if not sec_adm:
                sec_adm = Secretaria(nome="PREFEITURA MUNICIPAL", sigla="PMV", ativa=True)
                db.session.add(sec_adm)
                db.session.commit()

            senha_inicial = os.getenv("ADMIN_INITIAL_PASSWORD", "Mudar123@")

            user = User(
                username="admin",
                nome_completo="ADMINISTRADOR MASTER",
                is_admin=True,
                role="super_admin",
                secretaria_id=sec_adm.id,
                ativo=True,
            )
            user.set_password(senha_inicial)
            db.session.add(user)
            db.session.commit()
            print(f"ADMINISTRADOR CRIADO COM SENHA INICIAL: {senha_inicial}")


def atualizar_schema():
    """Migração aditiva segura para SQLite e PostgreSQL (Railway) — preserva 100% dos dados existentes."""
    with app.app_context():
        with db.engine.connect() as conn:
            # 1. Novas colunas por tabela (100% aditivas)
            migracoes_colunas = {
                "secretaria": [
                    ("municipio_id", "INTEGER"),
                    ("sigla", "VARCHAR(20)"),
                    ("cnpj", "VARCHAR(25)"),
                    ("endereco", "VARCHAR(255)"),
                    ("telefone", "VARCHAR(30)"),
                    ("email", "VARCHAR(120)"),
                    ("secretario_nome", "VARCHAR(150)"),
                    ("secretario_cargo", "VARCHAR(120)"),
                    ("secretario_cpf", "VARCHAR(30)"),
                    ("secretario_portaria", "VARCHAR(100)"),
                    ("teto_comissionados", "INTEGER DEFAULT 0"),
                    ("teto_folha_mensal", "FLOAT DEFAULT 0"),
                    ("ativa", "BOOLEAN DEFAULT TRUE"),
                ],
                "local_trabalho": [
                    ("secretaria_id", "INTEGER"),
                    ("tipo_unidade", "VARCHAR(40) DEFAULT 'UNIDADE'"),
                    ("ativa", "BOOLEAN DEFAULT TRUE"),
                    ("latitude", "FLOAT"),
                    ("longitude", "FLOAT"),
                    ("raio_permitido", "INTEGER DEFAULT 50"),
                ],
                "funcionario": [
                    ("padrinho_id", "INTEGER"),
                    ("funcao_id", "INTEGER"),
                    ("local_trabalho_id", "INTEGER"),
                    ("validado", "BOOLEAN DEFAULT FALSE"),
                    ("data_expedicao_rg", "DATE"),
                    ("jornada_trabalho", "VARCHAR(50)"),
                    ("crianca_assistida", "VARCHAR(150)"),
                    ("foto_biometria", "TEXT"),
                    ("face_descriptor", "TEXT"),
                    ("face_descriptor_atualizado_em", "TIMESTAMP"),
                    ("foto_path", "VARCHAR(255)"),
                    ("pai", "VARCHAR(150)"),
                    ("orgao_emissor_rg", "VARCHAR(20)"),
                    ("genero", "VARCHAR(20)"),
                    ("escolaridade", "VARCHAR(100)"),
                    ("especialidade", "VARCHAR(150)"),
                    ("cep", "VARCHAR(10)"),
                    ("bairro", "VARCHAR(100)"),
                    ("cidade", "VARCHAR(100) DEFAULT 'Valença do Piauí'"),
                    ("uf", "VARCHAR(2) DEFAULT 'PI'"),
                    ("is_pcd", "BOOLEAN DEFAULT FALSE"),
                    ("tipo_deficiencia", "VARCHAR(100)"),
                    ("qtd_dependentes", "INTEGER DEFAULT 0"),
                    ("ctps", "VARCHAR(50)"),
                    ("cnh", "VARCHAR(20)"),
                    ("contato_emergencia_nome", "VARCHAR(150)"),
                    ("contato_emergencia_tel", "VARCHAR(20)"),
                    ("tipo_sanguineo", "VARCHAR(5)"),
                    ("ativo", "BOOLEAN DEFAULT TRUE"),
                    ("cpf_limpo", "VARCHAR(11)"),
                    ("remuneracao_valor", "FLOAT DEFAULT 0"),
                    ("foto_3x4_b64", "TEXT"),
                    ("numero_portaria", "VARCHAR(80)"),
                    ("data_portaria", "DATE"),
                    ("zona_moradia", "VARCHAR(20) DEFAULT 'URBANA'"),
                    ("povoado_comunidade", "VARCHAR(120)"),
                    ("gratificacao_valor", "FLOAT DEFAULT 0"),
                    ("ano_exercicio_atual", "INTEGER DEFAULT 2026"),
                    ("municipio_id", "INTEGER"),
                    ("telefone_confirmado_em", "TIMESTAMP"),
                    ("telefone_confirmado_por_id", "INTEGER"),
                ],
                "registro_ponto": [
                    ("origem_validacao", "VARCHAR(40) DEFAULT 'FACIAL_CONFIRMADA'"),
                    ("status_validacao", "VARCHAR(30) DEFAULT 'VALIDADO'"),
                    ("confianca_facial", "FLOAT"),
                    ("hora_inicio_tentativa", "TIMESTAMP"),
                    ("hora_confirmacao", "TIMESTAMP"),
                ],
                "rescisao_historico": [
                    ("secretaria_id", "INTEGER"),
                    ("rg", "VARCHAR(20)"),
                    ("endereco", "VARCHAR(200)"),
                    ("num_contrato", "VARCHAR(50)"),
                ],
                "log_auditoria": [
                    ("secretaria_id", "INTEGER"),
                    ("nivel", "VARCHAR(20) DEFAULT 'INFO'"),
                    ("tabela_afetada", "VARCHAR(50)"),
                    ("registro_id", "INTEGER"),
                    ("dados_antigos", "TEXT"),
                    ("dados_novos", "TEXT"),
                    ("ip_origem", "VARCHAR(50)"),
                    ("user_agent", "VARCHAR(255)"),
                    ("rota_acessada", "VARCHAR(255)"),
                ],
                "contrato_gerado": [
                    ("municipio_id", "INTEGER"),
                    ("secretaria_id", "INTEGER"),
                    ("versao", "INTEGER DEFAULT 1"),
                    ("contrato_origem_id", "INTEGER"),
                    ("versao_anterior_id", "INTEGER"),
                    ("tipo_contrato", "VARCHAR(50) DEFAULT 'TEMPORARIO'"),
                    ("status_assinatura", "VARCHAR(40) DEFAULT 'AGUARDANDO_ASSINATURA'"),
                    ("modalidade_assinatura", "VARCHAR(60)"),
                    ("data_assinatura_eletronica", "TIMESTAMP"),
                    ("codigo_validacao", "VARCHAR(40)"),
                    ("hash_documento_sha256", "VARCHAR(64)"),
                    ("cancelado_em", "TIMESTAMP"),
                    ("cancelado_por_id", "INTEGER"),
                    ("motivo_cancelamento", "TEXT"),
                    ("editado", "BOOLEAN DEFAULT FALSE"),
                    ("motivo_edicao", "TEXT"),
                    ("data_edicao", "TIMESTAMP"),
                    ("quem_editou_id", "INTEGER"),
                ],
                "padrinho": [
                    ("categoria", "VARCHAR(50) DEFAULT 'LIDERANCA'"),
                    ("regiao_atuacao", "VARCHAR(150)"),
                    ("telefone", "VARCHAR(30)"),
                    ("meta_base", "INTEGER DEFAULT 0"),
                    ("observacoes", "TEXT"),
                    ("ativo", "BOOLEAN DEFAULT TRUE"),
                ],
                "local_votacao": [
                    ("tipo_zona", "VARCHAR(20) DEFAULT 'URBANA'"),
                    ("meta_cobertura", "INTEGER DEFAULT 0"),
                ],
                "assinatura_contrato": [
                    ("local_assinatura_json", "TEXT"),
                ],
                "configuracao_gestoor_sign": [
                    ("comtele_panel_mode", "VARCHAR(20) DEFAULT 'novo'"),
                    ("comtele_route_id", "INTEGER DEFAULT 17"),
                    ("comtele_api_key_enc", "TEXT"),
                    ("assinatura_secretaria_b64", "TEXT"),
                    ("testemunha1_nome", "VARCHAR(150)"),
                    ("testemunha1_cpf", "VARCHAR(20)"),
                    ("testemunha1_assinatura_b64", "TEXT"),
                    ("testemunha2_nome", "VARCHAR(150)"),
                    ("testemunha2_cpf", "VARCHAR(20)"),
                    ("testemunha2_assinatura_b64", "TEXT"),
                ],
                '"user"': [
                    ("municipio_id", "INTEGER"),
                    ("nome_completo", "VARCHAR(150)"),
                    ("email", "VARCHAR(120)"),
                    ("local_trabalho_id", "INTEGER"),
                    ("ativo", "BOOLEAN DEFAULT TRUE"),
                    ("tentativas_falhas", "INTEGER DEFAULT 0"),
                    ("bloqueado_ate", "TIMESTAMP"),
                    ("ultimo_login_em", "TIMESTAMP"),
                    ("ultimo_login_ip", "VARCHAR(50)"),
                    ("precisa_trocar_senha", "BOOLEAN DEFAULT FALSE"),
                    ("termo_aceito", "BOOLEAN DEFAULT FALSE"),
                    ("termo_aceito_em", "TIMESTAMP"),
                    ("pergunta_troca_senha_exibida", "BOOLEAN DEFAULT FALSE"),
                ],
                "funcao": [
                    ("secretaria_id", "INTEGER"),
                    ("compartilhada", "BOOLEAN DEFAULT FALSE"),
                ],
                "local_trabalho": [
                    ("anos_ofertados", "VARCHAR(100)"),
                ],
                "contrato_gerado": [
                    ("modelo_snapshot_json", "TEXT"),
                ],
                "historico_vinculo_exercicio": [
                    ("motivo_desligamento", "VARCHAR(120)"),
                    ("rescisao_id", "INTEGER"),
                    ("observacao_restrita_rh", "TEXT"),
                    ("impedimento_recontratacao_ate", "DATE"),
                    ("motivo_impedimento", "VARCHAR(255)"),
                ],
                "rescisao_historico": [
                    ("funcionario_id", "INTEGER"),
                    ("ano_exercicio", "INTEGER"),
                    ("local_trabalho", "VARCHAR(150)"),
                    ("motivo_desligamento", "VARCHAR(120)"),
                    ("observacao_restrita_rh", "TEXT"),
                    ("impedimento_recontratacao_ate", "DATE"),
                ],
            }

            for tabela, colunas in migracoes_colunas.items():
                for col, tipo in colunas:
                    try:
                        conn.execute(text(f"ALTER TABLE {tabela} ADD COLUMN {col} {tipo}"))
                        conn.commit()
                    except Exception:
                        conn.rollback()

            # Expande colunas e relaxa unicidade global -> composta por Secretaria em PostgreSQL (100% seguro, sem apagar dados!)
            for sql_alter in [
                "ALTER TABLE log_auditoria ALTER COLUMN acao TYPE VARCHAR(255)",
                "ALTER TABLE log_auditoria ALTER COLUMN alvo TYPE VARCHAR(500)",
                'ALTER TABLE "user" ALTER COLUMN role TYPE VARCHAR(40)',
                "ALTER TABLE funcao DROP CONSTRAINT IF EXISTS funcao_nome_key",
                "ALTER TABLE local_trabalho DROP CONSTRAINT IF EXISTS local_trabalho_nome_key",
            ]:
                try:
                    conn.execute(text(sql_alter))
                    conn.commit()
                except Exception:
                    conn.rollback()

            # Índices de performance
            for sql_idx in [
                "CREATE INDEX IF NOT EXISTS idx_funcionario_cpf_limpo ON funcionario (cpf_limpo)",
                "CREATE INDEX IF NOT EXISTS idx_funcionario_sec_ativo ON funcionario (secretaria_id, ativo)",
                "CREATE INDEX IF NOT EXISTS idx_local_trabalho_sec ON local_trabalho (secretaria_id)",
                "CREATE INDEX IF NOT EXISTS idx_funcao_sec ON funcao (secretaria_id)",
                "CREATE INDEX IF NOT EXISTS idx_log_auditoria_sec ON log_auditoria (secretaria_id)",
                "CREATE INDEX IF NOT EXISTS idx_prof_lotacao_func ON professor_lotacao_pedagogica (funcionario_id)",
                "CREATE INDEX IF NOT EXISTS idx_prof_lotacao_esc_ano ON professor_lotacao_pedagogica (local_trabalho_id, ano_escolar)",
                "CREATE INDEX IF NOT EXISTS idx_ind_aval_ciclo_esc_ano ON indicador_avaliacao_escola_ano (ciclo_id, local_trabalho_id, ano_escolar)",
                "CREATE INDEX IF NOT EXISTS idx_hist_vinculo_sec_ano_status ON historico_vinculo_exercicio (secretaria_id, ano_exercicio, status)",
                "CREATE INDEX IF NOT EXISTS idx_rescisao_func_ano ON rescisao_historico (funcionario_id, ano_exercicio)",
                "CREATE INDEX IF NOT EXISTS idx_cts_codigo ON certidao_tempo_servico (codigo_validacao)",
            ]:
                try:
                    conn.execute(text(sql_idx))
                    conn.commit()
                except Exception:
                    conn.rollback()

            # Valores padrão sem NULL
            for sql_upd in [
                "UPDATE funcionario SET ativo = TRUE WHERE ativo IS NULL",
                "UPDATE secretaria SET ativa = TRUE WHERE ativa IS NULL",
                "UPDATE local_trabalho SET ativa = TRUE WHERE ativa IS NULL",
                "UPDATE local_trabalho SET tipo_unidade = 'UNIDADE' WHERE tipo_unidade IS NULL",
                'UPDATE "user" SET ativo = TRUE WHERE ativo IS NULL',
                'UPDATE "user" SET tentativas_falhas = 0 WHERE tentativas_falhas IS NULL',
                'UPDATE "user" SET pergunta_troca_senha_exibida = FALSE WHERE pergunta_troca_senha_exibida IS NULL',
                "UPDATE log_auditoria SET nivel = 'INFO' WHERE nivel IS NULL",
            ]:
                try:
                    conn.execute(text(sql_upd))
                    conn.commit()
                except Exception:
                    conn.rollback()

            # Migração automática do nome da Função de Apoio
            try:
                conn.execute(
                    text(
                        "UPDATE funcao SET nome = 'PROFISSIONAL DE APOIO ESCOLAR (CUIDADOR)' "
                        "WHERE nome IN ('PROFISSIONAL DE APOIO / CUIDADOR', 'PROFISSIONAL DE APOIO (CUIDADOR)') "
                        "AND NOT EXISTS (SELECT 1 FROM funcao WHERE nome = 'PROFISSIONAL DE APOIO ESCOLAR (CUIDADOR)')"
                    )
                )
                conn.commit()
            except Exception:
                conn.rollback()

            try:
                row_nova = conn.execute(
                    text("SELECT id FROM funcao WHERE nome = 'PROFISSIONAL DE APOIO ESCOLAR (CUIDADOR)'")
                ).fetchone()
                if row_nova:
                    id_novo = row_nova[0]
                    rows_antigas = conn.execute(
                        text("SELECT id FROM funcao WHERE nome IN ('PROFISSIONAL DE APOIO / CUIDADOR', 'PROFISSIONAL DE APOIO (CUIDADOR)') AND id != :id_novo"),
                        {"id_novo": id_novo}
                    ).fetchall()
                    for r in rows_antigas:
                        id_antigo = r[0]
                        conn.execute(text("UPDATE funcionario SET funcao_id = :id_novo WHERE funcao_id = :id_antigo"), {"id_novo": id_novo, "id_antigo": id_antigo})
                        conn.execute(text("DELETE FROM funcao WHERE id = :id_antigo"), {"id_antigo": id_antigo})
                    conn.commit()
            except Exception:
                conn.rollback()

        # Garante novas tabelas (ex.: backup_historico)
        try:
            db.create_all()
        except Exception:
            pass

        # --- BACKFILL AUTOMÁTICO SEGURO DOS REGISTROS LEGADOS (2026 -> 2027) ---
        try:
            # 1. Preenche cpf_limpo e remuneracao_valor em funcionários legados
            funcs_sem_backfill = Funcionario.query.filter(
                (Funcionario.cpf_limpo.is_(None))
                | ((Funcionario.remuneracao.isnot(None)) & ((Funcionario.remuneracao_valor.is_(None)) | (Funcionario.remuneracao_valor == 0)))
            ).all()
            alterou_func = False
            for f in funcs_sem_backfill:
                if f.cpf and not f.cpf_limpo:
                    f.cpf_limpo = normalizar_cpf(f.cpf)[:11] or None
                    alterou_func = True
                if f.remuneracao and (not f.remuneracao_valor):
                    val = security.parse_remuneracao_float(f.remuneracao)
                    if val > 0:
                        f.remuneracao_valor = val
                        alterou_func = True
            if alterou_func:
                db.session.commit()

            # Descobre secretaria predominante (ex.: Educação) para vincular registros órfãos antigos
            sec_predominante_row = (
                db.session.query(Funcionario.secretaria_id, func.count(Funcionario.id))
                .group_by(Funcionario.secretaria_id)
                .order_by(func.count(Funcionario.id).desc())
                .first()
            )
            default_sec_id = sec_predominante_row[0] if sec_predominante_row else None
            if default_sec_id is None:
                first_sec = Secretaria.query.order_by(Secretaria.id.asc()).first()
                default_sec_id = first_sec.id if first_sec else None

            # 2. Vincula LocalTrabalho sem secretaria_id à secretaria predominante de seus servidores
            locais_orfaos = LocalTrabalho.query.filter(LocalTrabalho.secretaria_id.is_(None)).all()
            if locais_orfaos and default_sec_id:
                for loc in locais_orfaos:
                    row_sec = (
                        db.session.query(Funcionario.secretaria_id, func.count(Funcionario.id))
                        .filter(Funcionario.local_trabalho_id == loc.id)
                        .group_by(Funcionario.secretaria_id)
                        .order_by(func.count(Funcionario.id).desc())
                        .first()
                    )
                    loc.secretaria_id = row_sec[0] if row_sec else default_sec_id
                db.session.commit()

            # 2b. Vincula Funcao legada sem secretaria_id (e não compartilhada) à secretaria predominante de seus servidores
            funcoes_orfas = Funcao.query.filter(
                Funcao.secretaria_id.is_(None),
                (Funcao.compartilhada.is_(None)) | (Funcao.compartilhada.is_(False)),
            ).all()
            if funcoes_orfas and default_sec_id:
                for fn_o in funcoes_orfas:
                    row_sec = (
                        db.session.query(Funcionario.secretaria_id, func.count(Funcionario.id))
                        .filter(Funcionario.funcao_id == fn_o.id)
                        .group_by(Funcionario.secretaria_id)
                        .order_by(func.count(Funcionario.id).desc())
                        .first()
                    )
                    fn_o.secretaria_id = row_sec[0] if row_sec else default_sec_id
                    fn_o.compartilhada = False
                db.session.commit()

            # 3. Vincula ContratoGerado sem secretaria_id
            contratos_orfaos = ContratoGerado.query.filter(ContratoGerado.secretaria_id.is_(None)).all()
            if contratos_orfaos and default_sec_id:
                for cg in contratos_orfaos:
                    sec_c = None
                    if cg.funcionario_id:
                        f_c = db.session.get(Funcionario, cg.funcionario_id)
                        if f_c:
                            sec_c = f_c.secretaria_id
                    if not sec_c and cg.contratado_cpf:
                        cpf_c = normalizar_cpf(cg.contratado_cpf)
                        f_c = Funcionario.query.filter_by(cpf_limpo=cpf_c).first()
                        if f_c:
                            sec_c = f_c.secretaria_id
                    cg.secretaria_id = sec_c or default_sec_id
                db.session.commit()

            # 4. Vincula RescisaoHistorico sem secretaria_id
            rescisoes_orfas = RescisaoHistorico.query.filter(RescisaoHistorico.secretaria_id.is_(None)).all()
            if rescisoes_orfas and default_sec_id:
                for rh in rescisoes_orfas:
                    sec_r = None
                    if rh.cpf:
                        cpf_r = normalizar_cpf(rh.cpf)
                        f_r = Funcionario.query.filter_by(cpf_limpo=cpf_r).first()
                        if f_r:
                            sec_r = f_r.secretaria_id
                    rh.secretaria_id = sec_r or default_sec_id
                db.session.commit()

            # 5. Vincula OrganogramaExercicio sem secretaria_id
            orgs_orfaos = OrganogramaExercicio.query.filter(OrganogramaExercicio.secretaria_id.is_(None)).all()
            if orgs_orfaos and default_sec_id:
                for org in orgs_orfaos:
                    org.secretaria_id = default_sec_id
                db.session.commit()

            # 6. Garante Município padrão (Multi-Tenant) e vincula registros legados
            mun_padrao = Municipio.query.order_by(Municipio.id.asc()).first()
            if not mun_padrao:
                mun_padrao = Municipio(
                    nome=os.getenv("DEFAULT_MUNICIPIO_NOME", "Município de Valença do Piauí"),
                    uf=os.getenv("DEFAULT_MUNICIPIO_UF", "PI"),
                    cnpj=os.getenv("DEFAULT_MUNICIPIO_CNPJ", "06.095.146/0001-44"),
                    endereco=os.getenv(
                        "DEFAULT_MUNICIPIO_ENDERECO",
                        "Rua Epaminondas Nogueira, nº 1425, Bairro São Francisco, Valença do Piauí-PI",
                    ),
                    ativo=True,
                )
                db.session.add(mun_padrao)
                db.session.commit()

            secs_sem_mun = Secretaria.query.filter(Secretaria.municipio_id.is_(None)).all()
            if secs_sem_mun:
                for s in secs_sem_mun:
                    s.municipio_id = mun_padrao.id
                db.session.commit()

            funcs_sem_mun = Funcionario.query.filter(Funcionario.municipio_id.is_(None)).all()
            if funcs_sem_mun:
                for f in funcs_sem_mun:
                    sec_f = db.session.get(Secretaria, f.secretaria_id) if f.secretaria_id else None
                    f.municipio_id = (sec_f.municipio_id if sec_f and sec_f.municipio_id else mun_padrao.id)
                db.session.commit()

            users_sem_mun = User.query.filter(User.municipio_id.is_(None)).all()
            if users_sem_mun:
                for u in users_sem_mun:
                    # Super Admin Master mantém escopo multi-município se desejado, ou herda município padrão se tiver secretaria
                    if security.normalize_role(u) != "super_admin":
                        sec_u = db.session.get(Secretaria, u.secretaria_id) if u.secretaria_id else None
                        u.municipio_id = (sec_u.municipio_id if sec_u and sec_u.municipio_id else mun_padrao.id)
                db.session.commit()

            contratos_backfill = ContratoGerado.query.filter(
                (ContratoGerado.municipio_id.is_(None))
                | (ContratoGerado.versao.is_(None))
                | (ContratoGerado.status_assinatura.is_(None))
                | (ContratoGerado.tipo_contrato.is_(None))
            ).all()
            if contratos_backfill:
                for cg in contratos_backfill:
                    if cg.municipio_id is None:
                        sec_c = db.session.get(Secretaria, cg.secretaria_id) if cg.secretaria_id else None
                        cg.municipio_id = (sec_c.municipio_id if sec_c and sec_c.municipio_id else mun_padrao.id)
                    if cg.versao is None:
                        cg.versao = 1
                    if not cg.status_assinatura:
                        cg.status_assinatura = gestoor_sign_service.STATUS_AGUARDANDO
                    if not cg.tipo_contrato:
                        cg.tipo_contrato = "TEMPORARIO"
                db.session.commit()

            # Garante configuração padrão do Gestoor Sign para o município
            gestoor_sign_service.obter_ou_criar_config_municipio(
                db,
                {"ConfiguracaoGestoorSign": ConfiguracaoGestoorSign, "Municipio": Municipio},
                mun_padrao.id,
            )

            # Backfill automático do módulo Servidores por Exercício (servidores já rescindidos/exonerados)
            try:
                exercicios_service.backfill_servidores_exonerados(
                    db,
                    {
                        "Funcionario": Funcionario,
                        "HistoricoVinculoExercicio": HistoricoVinculoExercicio,
                        "RescisaoHistorico": RescisaoHistorico,
                    },
                )
            except Exception as e_bf_ex:
                print(f"Aviso backfill Servidores por Exercício: {e_bf_ex}")
                db.session.rollback()
        except Exception as e:
            db.session.rollback()
            print(f"Aviso backfill seguro: {e}")


@app.route("/api/aceitar_termo", methods=["POST"])
@login_required
def aceitar_termo():
    try:
        current_user.termo_aceito = True
        current_user.termo_aceito_em = datetime.utcnow()
        db.session.commit()

        registrar_log("Aceitou Termo", f"Usuário {current_user.username} aceitou o Termo de Responsabilidade e Segurança (LGPD)")

        data_formatada = current_user.termo_aceito_em.strftime("%d/%m/%Y às %H:%M")
        return {
            "success": True,
            "username": current_user.username,
            "data_aceite": data_formatada
        }
    except Exception as e:
        db.session.rollback()
        return {"success": False, "message": str(e)}, 500


@app.context_processor
def utility_processor():
    def buscar_contrato_existente(func):
        if not func:
            return None
        try:
            if func.id:
                c = ContratoGerado.query.filter_by(funcionario_id=func.id).first()
                if c:
                    return c
            if func.cpf and str(func.cpf).strip():
                c = ContratoGerado.query.filter_by(contratado_cpf=str(func.cpf).strip()).first()
                if c:
                    return c
            if func.nome and str(func.nome).strip():
                c = ContratoGerado.query.filter(db.func.upper(ContratoGerado.contratado_nome) == str(func.nome).strip().upper()).first()
                if c:
                    return c
        except Exception:
            pass
        return None
    return dict(buscar_contrato_existente=buscar_contrato_existente)


@app.route("/api/proximo_numero_contrato")
@login_required
@security.require_permission("view_contratos", api=True)
def api_proximo_numero_contrato():
    ano = request.args.get("ano", type=int) or datetime.now().year
    sec_id = (
        request.args.get("secretaria_id", type=int)
        if security.has_global_scope(current_user)
        else current_user.secretaria_id
    )
    proximo = gerar_proximo_numero_contrato(ano, secretaria_id=sec_id)
    return {"num_contrato": proximo}


@app.route("/gerar_contrato", methods=["POST"])
@login_required
@security.require_permission("manage_contratos", api=True)
def processar_gerar_contrato():
    try:
        funcionario_id = request.form.get("funcionario_id", type=int)
        contratado_cpf = request.form.get("contratado_cpf", "").strip()
        contratado_nome = request.form.get("contratado_nome", "").strip()

        func_obj = db.session.get(Funcionario, funcionario_id) if funcionario_id else None
        if func_obj and not security.can_access_record(current_user, func_obj):
            registrar_violacao_acesso(f"Gerar contrato funcionario_id={funcionario_id}")
            return {"success": False, "message": "Acesso negado: servidor pertence a outra secretaria."}, 403

        sec_id_contrato = (
            func_obj.secretaria_id
            if func_obj
            else (request.form.get("secretaria_id", type=int) if security.has_global_scope(current_user) else current_user.secretaria_id)
        )
        sec_obj = db.session.get(Secretaria, sec_id_contrato) if sec_id_contrato else None
        rep_padrao = obter_dados_representante_secretaria(sec_obj)

        # Verifica duplicidade de contrato ATIVO no mesmo exercício/servidor (ignora cancelados/substituídos)
        status_inativos = [gestoor_sign_service.STATUS_CANCELADO, gestoor_sign_service.STATUS_SUBSTITUIDO]
        existente = None
        if funcionario_id:
            existente = ContratoGerado.query.filter(
                ContratoGerado.funcionario_id == funcionario_id,
                ContratoGerado.status_assinatura.notin_(status_inativos),
            ).first()
        if not existente and contratado_cpf:
            existente = ContratoGerado.query.filter(
                ContratoGerado.contratado_cpf == contratado_cpf,
                ContratoGerado.status_assinatura.notin_(status_inativos),
            ).first()
        if not existente and contratado_nome:
            existente = ContratoGerado.query.filter(
                db.func.upper(ContratoGerado.contratado_nome) == contratado_nome.upper(),
                ContratoGerado.status_assinatura.notin_(status_inativos),
            ).first()

        if existente:
            return {
                "success": False,
                "message": f"Este servidor já possui um contrato gerado (Nº {existente.num_contrato}). Utilize a opção de edição na página 'Contratos Gerados' para alterá-lo.",
                "existente_num": existente.num_contrato,
                "existente_id": existente.id
            }, 400

        num_contrato = request.form.get("num_contrato")
        dt_inicio_str = request.form.get("dt_inicio")
        dt_termino_str = request.form.get("dt_termino")
        dt_assinatura_str = request.form.get("dt_assinatura")

        contratado_rg = request.form.get("contratado_rg", "").strip()
        contratado_nacionalidade = request.form.get("contratado_nacionalidade", "brasileiro(a)").strip()
        contratado_naturalidade = request.form.get("contratado_naturalidade", "piauiense").strip()
        contratado_estado_civil = request.form.get("contratado_estado_civil", "solteiro(a)").strip()
        contratado_endereco = request.form.get("contratado_endereco", "").strip()

        funcao_nome = request.form.get("funcao_nome", "").strip()
        jornada_trabalho = request.form.get("jornada_trabalho", "").strip()
        remuneracao = request.form.get("remuneracao", "").strip()
        remuneracao_extenso = request.form.get("remuneracao_extenso", "").strip()

        representante_nome = (request.form.get("representante_nome") or rep_padrao["nome"]).strip()
        representante_cargo = (request.form.get("representante_cargo") or rep_padrao["cargo"]).strip()
        representante_rg_cpf = (request.form.get("representante_rg_cpf") or rep_padrao["cpf"]).strip()
        representante_endereco = (request.form.get("representante_endereco") or rep_padrao["endereco"]).strip()

        dt_admissao_ficha = func_obj.dt_inicio if (func_obj and func_obj.dt_inicio) else None
        dt_inicio = parse_date(dt_inicio_str) if dt_inicio_str else (dt_admissao_ficha or date.today())
        dt_termino = parse_date(dt_termino_str) if dt_termino_str else None
        dt_assinatura = parse_date(dt_assinatura_str) if dt_assinatura_str else (dt_inicio or dt_admissao_ficha or date.today())
        ano_exercicio = dt_inicio.year if dt_inicio else datetime.now().year

        if not num_contrato:
            num_contrato = gerar_proximo_numero_contrato(ano_exercicio, secretaria_id=sec_id_contrato)

        mun_id_contrato = (
            sec_obj.municipio_id
            if sec_obj and sec_obj.municipio_id
            else (
                func_obj.municipio_id
                if func_obj and func_obj.municipio_id
                else security.get_user_municipio_id(current_user)
            )
        )
        if not mun_id_contrato:
            mun_def = Municipio.query.order_by(Municipio.id.asc()).first()
            mun_id_contrato = mun_def.id if mun_def else None

        tipo_contrato_form = (request.form.get("tipo_contrato") or "TEMPORARIO").strip().upper()
        modelo_snapshot_dict = obter_modelo_contrato_efetivo(sec_id_contrato, mun_id_contrato)
        modelo_snapshot_str = json.dumps(modelo_snapshot_dict, ensure_ascii=False)

        novo_contrato = ContratoGerado(
            municipio_id=mun_id_contrato,
            secretaria_id=sec_id_contrato,
            num_contrato=num_contrato,
            ano_exercicio=ano_exercicio,
            funcionario_id=funcionario_id,
            versao=1,
            tipo_contrato=tipo_contrato_form,
            status_assinatura=gestoor_sign_service.STATUS_AGUARDANDO,
            contratado_nome=contratado_nome,
            contratado_cpf=contratado_cpf,
            contratado_rg=contratado_rg,
            contratado_nacionalidade=contratado_nacionalidade,
            contratado_naturalidade=contratado_naturalidade,
            contratado_estado_civil=contratado_estado_civil,
            contratado_endereco=contratado_endereco,
            funcao_nome=funcao_nome,
            remuneracao=remuneracao,
            remuneracao_extenso=remuneracao_extenso,
            jornada_trabalho=jornada_trabalho,
            dt_inicio=dt_inicio,
            dt_termino=dt_termino,
            dt_assinatura=dt_assinatura,
            representante_nome=representante_nome,
            representante_cargo=representante_cargo,
            representante_rg_cpf=representante_rg_cpf,
            representante_endereco=representante_endereco,
            modelo_snapshot_json=modelo_snapshot_str,
            quem_gerou_id=current_user.id,
            data_geracao=datetime.utcnow()
        )

        db.session.add(novo_contrato)
        db.session.commit()

        registrar_log("Gerou Contrato", f"Contrato Nº {num_contrato} - {contratado_nome}", secretaria_id=sec_id_contrato)

        return {
            "success": True,
            "contrato_id": novo_contrato.id,
            "view_url": url_for("visualizar_contrato_documento", id=novo_contrato.id)
        }
    except Exception as e:
        db.session.rollback()
        return {"success": False, "message": str(e)}, 500


@app.route("/contrato/alterar_data_assinatura/<int:id>", methods=["POST"])
@login_required
@security.require_permission("manage_contratos", api=True)
def alterar_data_assinatura_contrato(id):
    contrato = db.session.get(ContratoGerado, id)
    if not contrato:
        return {"success": False, "message": "Contrato não encontrado."}, 404
    if not security.can_access_record(current_user, contrato):
        registrar_violacao_acesso(f"Alterar assinatura contrato_id={id}")
        return {"success": False, "message": "Acesso negado: contrato pertence a outra secretaria."}, 403

    if contrato.status_assinatura in (
        gestoor_sign_service.STATUS_ASSINADO,
        gestoor_sign_service.STATUS_CANCELADO,
        gestoor_sign_service.STATUS_SUBSTITUIDO,
    ):
        return {
            "success": False,
            "message": "Contratos já assinados eletronicamente, substituídos ou cancelados não podem ter sua data alterada diretamente. Gere uma nova versão se necessário.",
        }, 400

    data_json = request.get_json(silent=True) or {}
    dt_assinatura_str = (
        request.form.get("dt_assinatura")
        or data_json.get("dt_assinatura")
        or ""
    ).strip()

    nova_dt = parse_date(dt_assinatura_str)
    if not nova_dt:
        return {"success": False, "message": "Data de assinatura inválida."}, 400

    try:
        contrato.dt_assinatura = nova_dt
        db.session.commit()
        return {
            "success": True,
            "contrato_id": contrato.id,
            "dt_assinatura_iso": nova_dt.isoformat(),
            "dt_assinatura_formatada": nova_dt.strftime("%d/%m/%Y"),
            "dt_assinatura_extenso": formatar_data_extenso(nova_dt),
        }
    except Exception as e:
        db.session.rollback()
        return {"success": False, "message": str(e)}, 500


@app.route("/contrato/editar/<int:id>", methods=["POST"])
@login_required
@security.require_permission("manage_contratos", api=True)
def editar_contrato(id):
    contrato = db.session.get(ContratoGerado, id)
    if not contrato:
        return {"success": False, "message": "Contrato não encontrado."}, 404
    if not security.can_access_record(current_user, contrato):
        registrar_violacao_acesso(f"Editar contrato_id={id}")
        return {"success": False, "message": "Acesso negado: contrato pertence a outra secretaria."}, 403

    if contrato.status_assinatura in (
        gestoor_sign_service.STATUS_CANCELADO,
        gestoor_sign_service.STATUS_SUBSTITUIDO,
    ):
        return {
            "success": False,
            "message": "Contratos cancelados ou substituídos não podem ser editados.",
        }, 400

    # Integridade Gestoor Sign: editar contrato JÁ ASSINADO cria obrigatoriamente uma NOVA VERSÃO (v+1)
    gerar_versao_por_assinatura = contrato.status_assinatura == gestoor_sign_service.STATUS_ASSINADO

    motivo = request.form.get("motivo_edicao", "").strip()

    try:
        novo_nome = request.form.get("contratado_nome", "").strip()
        novo_cpf = request.form.get("contratado_cpf", "").strip()
        novo_rg = request.form.get("contratado_rg", "").strip()
        novo_nac = request.form.get("contratado_nacionalidade", "brasileiro(a)").strip()
        novo_nat = request.form.get("contratado_naturalidade", "piauiense").strip()
        novo_ec = request.form.get("contratado_estado_civil", "solteiro(a)").strip()
        novo_end = request.form.get("contratado_endereco", "").strip()

        nova_funcao = request.form.get("funcao_nome", "").strip()
        nova_jornada = request.form.get("jornada_trabalho", "").strip()
        nova_rem = request.form.get("remuneracao", "").strip()
        nova_rem_ext = request.form.get("remuneracao_extenso", "").strip()

        dt_inicio_str = request.form.get("dt_inicio")
        dt_termino_str = request.form.get("dt_termino")
        dt_assinatura_str = request.form.get("dt_assinatura")

        novo_dt_inicio = parse_date(dt_inicio_str) if dt_inicio_str else contrato.dt_inicio
        novo_dt_termino = parse_date(dt_termino_str) if dt_termino_str else contrato.dt_termino
        novo_dt_assinatura = parse_date(dt_assinatura_str) if dt_assinatura_str else contrato.dt_assinatura

        novo_rep_nome = request.form.get("representante_nome", contrato.representante_nome or "").strip()
        novo_rep_cargo = request.form.get("representante_cargo", contrato.representante_cargo or "").strip()
        novo_rep_cpf = request.form.get("representante_rg_cpf", contrato.representante_rg_cpf or "").strip()
        novo_rep_end = request.form.get("representante_endereco", contrato.representante_endereco or "").strip()

        alterou_outros_campos = any([
            novo_nome != (contrato.contratado_nome or "").strip(),
            novo_cpf != (contrato.contratado_cpf or "").strip(),
            novo_rg != (contrato.contratado_rg or "").strip(),
            novo_nac != (contrato.contratado_nacionalidade or "brasileiro(a)").strip(),
            novo_nat != (contrato.contratado_naturalidade or "piauiense").strip(),
            novo_ec != (contrato.contratado_estado_civil or "solteiro(a)").strip(),
            novo_end != (contrato.contratado_endereco or "").strip(),
            nova_funcao != (contrato.funcao_nome or "").strip(),
            nova_jornada != (contrato.jornada_trabalho or "").strip(),
            nova_rem != (contrato.remuneracao or "").strip(),
            nova_rem_ext != (contrato.remuneracao_extenso or "").strip(),
            novo_dt_inicio != contrato.dt_inicio,
            novo_dt_termino != contrato.dt_termino,
            novo_rep_nome != (contrato.representante_nome or "").strip(),
            novo_rep_cargo != (contrato.representante_cargo or "").strip(),
            novo_rep_cpf != (contrato.representante_rg_cpf or "").strip(),
            novo_rep_end != (contrato.representante_endereco or "").strip(),
        ])

        if (alterou_outros_campos or gerar_versao_por_assinatura) and not motivo:
            return {"success": False, "message": "É obrigatório informar o motivo da edição/retificação ao alterar dados de um contrato."}, 400

        if gerar_versao_por_assinatura:
            novo_v = gestoor_sign_service.gerar_nova_versao_contrato(
                db=db,
                models=_gestoor_sign_models_ctx(),
                contrato_anterior=contrato,
                user=current_user,
                motivo=motivo,
                req_info=_get_req_info(),
                overrides={
                    "contratado_nome": novo_nome,
                    "contratado_cpf": novo_cpf,
                    "contratado_rg": novo_rg,
                    "contratado_nacionalidade": novo_nac,
                    "contratado_naturalidade": novo_nat,
                    "contratado_estado_civil": novo_ec,
                    "contratado_endereco": novo_end,
                    "funcao_nome": nova_funcao,
                    "jornada_trabalho": nova_jornada,
                    "remuneracao": nova_rem,
                    "remuneracao_extenso": nova_rem_ext,
                    "dt_inicio": novo_dt_inicio,
                    "dt_termino": novo_dt_termino,
                    "dt_assinatura": novo_dt_assinatura,
                    "representante_nome": novo_rep_nome,
                    "representante_cargo": novo_rep_cargo,
                    "representante_rg_cpf": novo_rep_cpf,
                    "representante_endereco": novo_rep_end,
                },
            )
            registrar_log(
                "Gerou Nova Versão Contrato",
                f"Contrato Nº {novo_v.num_contrato} v{novo_v.versao} ({novo_v.contratado_nome}) - Motivo: {motivo}",
                secretaria_id=novo_v.secretaria_id,
            )
            return {
                "success": True,
                "nova_versao": True,
                "versao": novo_v.versao,
                "contrato_id": novo_v.id,
                "message": f"Nova versão (v{novo_v.versao}) criada. A versão anterior foi preservada como SUBSTITUÍDA e um novo procedimento no Gestoor Sign é obrigatório.",
                "view_url": url_for("visualizar_contrato_documento", id=novo_v.id),
            }

        contrato.contratado_nome = novo_nome
        contrato.contratado_cpf = novo_cpf
        contrato.contratado_rg = novo_rg
        contrato.contratado_nacionalidade = novo_nac
        contrato.contratado_naturalidade = novo_nat
        contrato.contratado_estado_civil = novo_ec
        contrato.contratado_endereco = novo_end

        contrato.funcao_nome = nova_funcao
        contrato.jornada_trabalho = nova_jornada
        contrato.remuneracao = nova_rem
        contrato.remuneracao_extenso = nova_rem_ext

        contrato.dt_inicio = novo_dt_inicio
        contrato.dt_termino = novo_dt_termino
        contrato.dt_assinatura = novo_dt_assinatura

        contrato.representante_nome = novo_rep_nome
        contrato.representante_cargo = novo_rep_cargo
        contrato.representante_rg_cpf = novo_rep_cpf
        contrato.representante_endereco = novo_rep_end

        if alterou_outros_campos:
            contrato.editado = True
            contrato.motivo_edicao = motivo
            contrato.data_edicao = datetime.utcnow()
            contrato.quem_editou_id = current_user.id

        db.session.commit()

        if alterou_outros_campos:
            registrar_log("Editou Contrato", f"Contrato Nº {contrato.num_contrato} ({contrato.contratado_nome}) - Motivo: {motivo}", secretaria_id=contrato.secretaria_id)

        return {
            "success": True,
            "contrato_id": contrato.id,
            "view_url": url_for("visualizar_contrato_documento", id=contrato.id)
        }
    except Exception as e:
        db.session.rollback()
        return {"success": False, "message": str(e)}, 500


@app.route("/contratos")
@login_required
@security.require_permission("view_contratos")
def pagina_contratos():
    historico = security.scope_query(
        ContratoGerado.query, ContratoGerado, current_user
    ).order_by(ContratoGerado.data_geracao.desc()).all()
    return render_template("contratos_painel.html", historico=historico)


def formatar_remuneracao_rs(valor_str):
    if not valor_str:
        return "R$0,00"
    v = str(valor_str).strip()
    if not v.startswith("R$"):
        return f"R${v}"
    return v


@app.route("/contrato/documento/<int:id>")
@login_required
@security.require_permission("view_contratos")
def visualizar_contrato_documento(id):
    contrato = db.session.get(ContratoGerado, id)
    if not contrato:
        return "Contrato não encontrado", 404
    if not security.can_access_record(current_user, contrato):
        registrar_violacao_acesso(f"Visualizar contrato_id={id}")
        return "Acesso negado", 403

    dt_ass = contrato.dt_assinatura or contrato.dt_inicio or (contrato.funcionario.dt_inicio if contrato.funcionario else None)
    assinatura_selada = (
        AssinaturaContrato.query.filter_by(
            contrato_id=contrato.id,
            status=gestoor_sign_service.SESSAO_ASSINADA,
        )
        .order_by(AssinaturaContrato.id.desc())
        .first()
    )

    contrato_dict = gestoor_sign_service.montar_contexto_contrato_pdf(
        contrato=contrato,
        db=db,
        models=_gestoor_sign_models_ctx(),
        format_data_extenso=formatar_data_extenso,
        format_rem_rs=formatar_remuneracao_rs,
    )
    contrato_dict.update(
        {
            "status_assinatura": contrato.status_assinatura or gestoor_sign_service.STATUS_AGUARDANDO,
            "status_assinatura_label": gestoor_sign_service.STATUS_LABELS.get(
                contrato.status_assinatura or gestoor_sign_service.STATUS_AGUARDANDO,
                "Aguardando Assinatura",
            ),
            "codigo_validacao": contrato.codigo_validacao or (assinatura_selada.codigo_validacao if assinatura_selada else None),
            "assinatura_selada_id": assinatura_selada.id if assinatura_selada else None,
            "assinado_em_brt": gestoor_sign_service.format_brt(assinatura_selada.assinado_em) if assinatura_selada else None,
            "dt_assinatura_iso": dt_ass.isoformat() if dt_ass else "",
        }
    )

    return render_template("contrato_documento.html", contrato=contrato_dict)


@app.route("/contrato/extrato/<int:id>")
@login_required
@security.require_permission("view_contratos")
def visualizar_contrato_extrato(id):
    contrato = db.session.get(ContratoGerado, id)
    if not contrato:
        return "Contrato não encontrado", 404
    if not security.can_access_record(current_user, contrato):
        registrar_violacao_acesso(f"Visualizar extrato contrato_id={id}")
        return "Acesso negado", 403

    dt_ass_ext = contrato.dt_assinatura or contrato.dt_inicio or (contrato.funcionario.dt_inicio if contrato.funcionario else None)
    contrato_dict = gestoor_sign_service.montar_contexto_contrato_pdf(
        contrato=contrato,
        db=db,
        models=_gestoor_sign_models_ctx(),
        format_data_extenso=formatar_data_extenso,
        format_rem_rs=formatar_remuneracao_rs,
    )
    contrato_dict["dt_assinatura_iso"] = dt_ass_ext.isoformat() if dt_ass_ext else ""

    return render_template("contrato_extrato.html", contrato=contrato_dict)


@app.route("/contrato/excluir/<int:id>", methods=["POST"])
@login_required
@security.require_permission("delete_permanently")
def excluir_contrato(id):
    contrato = db.session.get(ContratoGerado, id)
    if not contrato:
        flash("Contrato não encontrado.", "danger")
        return redirect(url_for("pagina_contratos"))

    # Proteção contra exclusão de contratos com assinatura ou histórico no Gestoor Sign
    tem_assinatura = AssinaturaContrato.query.filter_by(contrato_id=contrato.id).first() is not None
    if contrato.status_assinatura == gestoor_sign_service.STATUS_ASSINADO or tem_assinatura:
        flash(
            f"Contrato Nº {contrato.num_contrato} possui registro de assinatura/auditoria no Gestoor Sign e não pode ser excluído fisicamente. Utilize o cancelamento lógico ou geração de nova versão.",
            "error",
        )
        return redirect(url_for("pagina_contratos"))

    try:
        num = contrato.num_contrato
        nome = contrato.contratado_nome
        sec_id = contrato.secretaria_id
        db.session.delete(contrato)
        db.session.commit()
        registrar_log("Excluiu Contrato", f"Contrato Nº {num} - {nome}", nivel="WARN", secretaria_id=sec_id)
        flash(f"Contrato Nº {num} excluído com sucesso.", "success")
    except Exception as e:
        db.session.rollback()
        flash(f"Erro ao excluir contrato: {str(e)}", "danger")

    return redirect(url_for("pagina_contratos"))


@app.route("/imprimir_encaminhamento/<int:id>")
@login_required
@security.require_permission("view_rh")
def imprimir_encaminhamento(id):
    funcionario = db.session.get(Funcionario, id)
    if not funcionario:
        return "Funcionário não encontrado", 404
    if not security.can_access_record(current_user, funcionario):
        registrar_violacao_acesso(f"Encaminhamento funcionario_id={id}")
        return "Acesso negado", 403

    hoje = datetime.now()
    meses = [
        "Janeiro", "Fevereiro", "Março", "Abril", "Maio", "Junho",
        "Julho", "Agosto", "Setembro", "Outubro", "Novembro", "Dezembro",
    ]
    data_extenso = f"{hoje.day} de {meses[hoje.month - 1]} de {hoje.year}"

    return render_template(
        "encaminhamento.html",
        funcionario=funcionario,
        data_extenso=data_extenso,
        ano=hoje.year,
    )


@app.route("/apoio_pedagogico")
@login_required
@security.require_permission("view_admin_panel")
def apoio_pedagogico():
    cuidadores = (
        security.scope_query(Funcionario.query.join(Funcao), Funcionario, current_user)
        .filter(
            Funcao.nome.in_(
                [
                    "PROFISSIONAL DE APOIO ESCOLAR (CUIDADOR)",
                    "PROFISSIONAL DE APOIO / CUIDADOR",
                ]
            ),
            Funcionario.crianca_assistida.isnot(None),
        )
        .order_by(Funcionario.crianca_assistida)
        .all()
    )
    return render_template("apoio_pedagogico.html", cuidadores=cuidadores)


@app.route("/fotos")
@login_required
@security.require_permission("view_rh")
def gerenciar_fotos():
    funcionarios = security.scope_query(
        Funcionario.query, Funcionario, current_user
    ).order_by(Funcionario.nome).all()
    return render_template("fotos.html", funcionarios=funcionarios)


@app.route("/admin/folha_pagamento", methods=["GET"])
@login_required
@security.require_permission("view_folha")
def folha_pagamento():
    locais_trabalho = security.scope_query(
        LocalTrabalho.query, LocalTrabalho, current_user
    ).order_by(LocalTrabalho.nome).all()

    local_id_filtro = request.args.get("local_id")
    funcionarios_folha = []
    local_selecionado = None

    if local_id_filtro:
        local_selecionado = db.session.get(LocalTrabalho, local_id_filtro)
        if local_selecionado and security.can_access_record(current_user, local_selecionado):
            funcionarios_folha = (
                security.scope_query(
                    Funcionario.query.filter_by(local_trabalho_id=local_id_filtro),
                    Funcionario,
                    current_user,
                )
                .order_by(Funcionario.nome)
                .all()
            )
        else:
            local_selecionado = None

    sec_id_folha = (
        local_selecionado.secretaria_id
        if local_selecionado and local_selecionado.secretaria_id
        else (current_user.secretaria_id if not security.has_global_scope(current_user) else None)
    )
    assinatura_gestor = obter_assinatura_oficial_secretaria(sec_id_folha) if sec_id_folha else None

    return render_template(
        "folha_pagamento.html",
        locais_trabalho=locais_trabalho,
        funcionarios_folha=funcionarios_folha,
        local_selecionado=local_selecionado,
        assinatura_gestor=assinatura_gestor,
    )


@app.route("/admin/ponto", methods=["GET"])
@login_required
@security.require_permission("view_ponto")
def painel_ponto():
    """Painel interno para visualizar registros de ponto (isolado por secretaria/unidade)."""
    is_global = security.has_global_scope(current_user)
    secretaria_id = request.args.get("secretaria_id") if is_global else str(current_user.secretaria_id or "")
    busca_nome = request.args.get("busca_nome")
    mes = request.args.get("mes")
    inicio_20 = request.args.get("inicio_20", "07:00")
    inicio_40 = request.args.get("inicio_40", "07:00")
    entrada_2 = request.args.get("entrada_2", "13:30")
    tolerancia_min = request.args.get("tolerancia_min", "0")

    if not mes:
        mes = datetime.utcnow().strftime("%Y-%m")

    try:
        tolerancia_min = int(tolerancia_min)
    except:
        tolerancia_min = 0

    def parse_hhmm(hhmm):
        try:
            hh, mm = str(hhmm).split(":", 1)
            return int(hh), int(mm)
        except:
            return None, None

    hh20, mm20 = parse_hhmm(inicio_20)
    hh40, mm40 = parse_hhmm(inicio_40)
    hh2, mm2 = parse_hhmm(entrada_2)

    def parse_jornada_trabalho(jornada_str):
        if not jornada_str:
            return None
        try:
            num = int("".join([c for c in str(jornada_str) if c.isdigit()]))
            if num in (20, 30, 40):
                return num
        except:
            pass
        return None

    def calcular_atraso_min(entrada_dt, jornada_trabalho, entrada_idx):
        if not entrada_dt:
            return 0

        jornada = parse_jornada_trabalho(jornada_trabalho)
        exp_hh = None
        exp_mm = None

        # 0 = primeira entrada do dia (07:00)
        # 1 = retorno do intervalo (13:30)
        if entrada_idx == 0:
            if jornada == 20 and (hh20 is not None and mm20 is not None):
                exp_hh, exp_mm = hh20, mm20
            elif jornada == 40 and (hh40 is not None and mm40 is not None):
                exp_hh, exp_mm = hh40, mm40
            elif jornada in (None, 20, 40):
                # Caso jornada esteja vazia, tenta usar 40h (mais comum no seu exemplo).
                if hh40 is not None and mm40 is not None:
                    exp_hh, exp_mm = hh40, mm40
        elif entrada_idx == 1:
            if hh2 is not None and mm2 is not None:
                exp_hh, exp_mm = hh2, mm2
        else:
            return 0

        if exp_hh is None or exp_mm is None:
            return 0

        exp_dt = entrada_dt.replace(hour=exp_hh, minute=exp_mm, second=0, microsecond=0)

        atraso = int((entrada_dt - exp_dt).total_seconds() / 60)
        if atraso <= 0:
            return 0
        atraso_liquido = atraso - tolerancia_min if tolerancia_min else atraso
        return max(0, atraso_liquido)

    # Intervalo do mês (UTC/naive)
    start_month = datetime.strptime(mes, "%Y-%m")
    if start_month.month == 12:
        end_month = datetime(start_month.year + 1, 1, 1)
    else:
        end_month = datetime(start_month.year, start_month.month + 1, 1)

    query = security.scope_query(
        RegistroPonto.query.join(Funcionario), Funcionario, current_user
    )
    if secretaria_id and is_global:
        query = query.filter(Funcionario.secretaria_id == secretaria_id)
    if busca_nome:
        termo = f"%{busca_nome.upper()}%"
        query = query.filter(Funcionario.nome.like(termo))

    secretarias = (
        Secretaria.query.order_by(Secretaria.nome).all()
        if is_global
        else Secretaria.query.filter_by(id=current_user.secretaria_id).all()
    )

    query_mes = query.filter(
        RegistroPonto.data_hora >= start_month, RegistroPonto.data_hora < end_month
    )

    # Para a tabela (performance)
    registros = query_mes.order_by(RegistroPonto.data_hora.desc()).limit(1000).all()

    # Para o resumo (atraso por servidor)
    entradas_mes = (
        query_mes.filter(RegistroPonto.tipo == "entrada")
        .order_by(RegistroPonto.data_hora.desc())
        .all()
    )

    # Calcula atraso considerando:
    # - primeira entrada do dia (entrada_idx=0)
    # - retorno do intervalo (entrada_idx=1)
    # Soma em minutos e depois converte para horas no resumo.
    entradas_por_dia = {}
    for e in entradas_mes:
        if not getattr(e, "data_hora", None):
            continue
        dia = e.data_hora.date()
        k = (e.funcionario_id, dia)
        entradas_por_dia.setdefault(k, []).append(e)

    entry_id_to_atraso = {}
    resumo = {}
    atraso_total_geral_min = 0

    for (func_id, dia), entries in entradas_por_dia.items():
        entries_sorted = sorted(entries, key=lambda x: x.data_hora)

        # Só consideramos as duas primeiras entradas do dia.
        for idx, e in enumerate(entries_sorted[:2]):
            atraso = calcular_atraso_min(
                e.data_hora, e.funcionario.jornada_trabalho, idx
            )
            entry_id_to_atraso[e.id] = atraso
            atraso_total_geral_min += atraso

            if func_id not in resumo:
                resumo[func_id] = {
                    "funcionario_id": func_id,
                    "nome": e.funcionario.nome,
                    "total_minutos": 0,
                    "total_horas": 0.0,
                }
            resumo[func_id]["total_minutos"] += atraso

    # Atribui atraso por linha (apenas para entradas exibidas no limite da tabela)
    for r in registros:
        r.atraso_minutos = 0
        if getattr(r, "tipo", None) == "entrada":
            r.atraso_minutos = entry_id_to_atraso.get(r.id, 0)

    for key, v in resumo.items():
        v["total_horas"] = round(v["total_minutos"] / 60.0, 2)

    resumo_servidores = list(resumo.values())
    resumo_servidores.sort(key=lambda x: x["total_minutos"], reverse=True)

    return render_template(
        "ponto_admin.html",
        registros=registros,
        secretarias=secretarias,
        filtro_secretaria=secretaria_id,
        filtro_nome=busca_nome or "",
        mes=mes,
        inicio_20=inicio_20,
        inicio_40=inicio_40,
        entrada_2=entrada_2,
        tolerancia_min=tolerancia_min,
        atraso_total_geral_min=atraso_total_geral_min,
        atraso_total_geral_horas=round(atraso_total_geral_min / 60.0, 2),
        resumo_servidores=resumo_servidores,
    )


@app.route("/exportar_migracao")
@login_required
@security.require_permission("export_rh")
def exportar_migracao():
    funcionarios = security.scope_query(Funcionario.query, Funcionario, current_user).all()
    output = io.StringIO()
    writer = csv.writer(output, delimiter=";")

    # Cabeçalho que o Gestor 360 espera ler
    header = [
        "Nº CONTRATO",
        "NOME",
        "CPF",
        "RG",
        "DATA NASCIMENTO",
        "NOME DA MÃE",
        "EMAIL",
        "PIS/PASEP",
        "VÍNCULO",
        "LOCAL",
        "ESCOLA_ID",
        "CLASSE/NÍVEL",
        "Nº CONTRA CHEQUE",
        "NACIONALIDADE",
        "ESTADO CIVIL",
        "TELEFONE",
        "ENDEREÇO",
        "FUNÇÃO",
        "LOTAÇÃO",
        "CARGA HORÁRIA",
        "REMUNERAÇÃO",
        "DADOS BANCÁRIOS",
        "DATA INÍCIO",
        "DATA SAÍDA",
        "OBSERVAÇÕES",
    ]
    writer.writerow(header)

    def formatar_data(dt):
        if not dt:
            return ""
        try:
            return dt.strftime("%Y-%m-%d")
        except:
            return ""

    for f in funcionarios:
        # Garantia contra Erro 404
        contrato = f.num_vinculo if f.num_vinculo else f"MIG-{f.id}"

        # Lógica para Dados Bancários (unindo os campos do seu formulário)
        dados_bancarios = (
            f"Bco: {f.banco}, Ag: {f.agencia}, Cta: {f.conta}" if f.banco else ""
        )

        writer.writerow(
            [
                contrato,  # Nº CONTRATO
                f.nome.upper() if f.nome else "",  # NOME
                f.cpf if f.cpf else "",  # CPF
                f.rg if f.rg else "",  # RG
                formatar_data(f.data_nasc),  # DATA NASCIMENTO (Confirmado: data_nasc)
                f.mae.upper() if f.mae else "",  # NOME DA MÃE (Confirmado: mae)
                f.email if f.email else "",  # EMAIL
                f.pis if f.pis else "",  # PIS/PASEP (Confirmado: pis)
                f.tipo_vinculo if f.tipo_vinculo else "CONTRATADO",  # VÍNCULO
                f.local_trabalho.nome if f.local_trabalho else "SEME",  # LOCAL
                (
                    f.local_trabalho_id if f.local_trabalho_id else ""
                ),  # ESCOLA_ID (Usando local_trabalho_id)
                f.classe if f.classe else "",  # CLASSE/NÍVEL
                f.contracheque if f.contracheque else "",  # Nº CONTRA CHEQUE
                f.nacionalidade if f.nacionalidade else "BRASILEIRA",  # NACIONALIDADE
                f.estado_civil if f.estado_civil else "SOLTEIRO(A)",  # ESTADO CIVIL
                f.telefone if f.telefone else "",  # TELEFONE
                f.endereco.upper() if f.endereco else "",  # ENDEREÇO
                f.funcao.nome if f.funcao else "AUXILIAR",  # FUNÇÃO
                f.lotacao if f.lotacao else "EDUCAÇÃO",  # LOTAÇÃO
                f.jornada_trabalho if f.jornada_trabalho else "40",  # CARGA HORÁRIA
                f.remuneracao if f.remuneracao else "0.00",  # REMUNERAÇÃO
                dados_bancarios,  # DADOS BANCÁRIOS
                formatar_data(f.dt_inicio),  # DATA INÍCIO (Confirmado: dt_inicio)
                formatar_data(f.dt_termino),  # DATA SAÍDA (Confirmado: dt_termino)
                "Migração automática Ficha2026",  # OBSERVAÇÕES
            ]
        )

    output.seek(0)
    return Response(
        output.getvalue().encode("utf-8-sig"),
        mimetype="text/csv",
        headers={
            "Content-Disposition": "attachment;filename=migracao_pronta_gestor360.csv"
        },
    )


@app.route("/admin/movimentar_servidor", methods=["POST"])
@login_required
@security.require_permission("move_servidores")
def movimentar_servidor():
    func_id = request.form.get("funcionario_id")
    nova_funcao_id = request.form.get("nova_funcao_id")
    novo_local_id = request.form.get("novo_local_id")

    funcionario = db.session.get(Funcionario, func_id)

    if not funcionario:
        flash("Funcionário não encontrado.", "error")
        return redirect(url_for("admin_dashboard"))

    if not security.can_access_record(current_user, funcionario):
        registrar_violacao_acesso(f"Movimentar funcionario_id={func_id}")
        flash("Acesso negado: servidor pertence a outra secretaria.", "error")
        return redirect(url_for("admin_dashboard", tab="dados"))

    if novo_local_id and not security.has_global_scope(current_user):
        loc_dest = db.session.get(LocalTrabalho, int(novo_local_id))
        if loc_dest and not security.can_access_record(current_user, loc_dest):
            registrar_violacao_acesso(f"Movimentar para local_id={novo_local_id} de outra secretaria")
            flash("Acesso negado: local de destino pertence a outra secretaria.", "error")
            return redirect(url_for("admin_dashboard", tab="dados"))

    mudou_funcao = str(funcionario.funcao_id) != str(nova_funcao_id)
    mudou_local = str(funcionario.local_trabalho_id) != str(novo_local_id)

    if not mudou_funcao and not mudou_local:
        flash("Nenhuma alteração foi feita.", "info")
        return redirect(url_for("admin_dashboard", tab="dados"))

    # Registrar histórico ANTES de mudar
    historico = HistoricoLotacao(
        funcionario_id=funcionario.id,
        antiga_secretaria=(
            funcionario.secretaria.nome if funcionario.secretaria else "N/A"
        ),
        antigo_local=(
            funcionario.local_trabalho.nome if funcionario.local_trabalho else "N/A"
        ),
        antiga_funcao=funcionario.funcao.nome if funcionario.funcao else "N/A",
        quem_mudou_id=current_user.id,
    )
    db.session.add(historico)

    if mudou_funcao:
        funcionario.funcao_id = nova_funcao_id
    if mudou_local:
        funcionario.local_trabalho_id = novo_local_id

    registrar_log("MOVIMENTOU", f"Servidor: {funcionario.nome}")
    db.session.commit()
    flash(f"Servidor {funcionario.nome} movimentado com sucesso!", "success")

    return redirect(url_for("admin_dashboard", tab="dados"))


def processar_pdf_para_excel(pdf_path, output_excel):
    dados = []
    with pdfplumber.open(pdf_path) as pdf:
        for page in pdf.pages:
            table = page.extract_table()
            if table:
                dados.extend(table[1:])

    df = pd.DataFrame(
        dados, columns=["NOME_CPF", "LOTACAO_LOCAL", "FUNCAO_VINCULO", "QUEM_INDICOU"]
    )

    with pd.ExcelWriter(output_excel) as writer:
        for local, group in df.groupby("LOTACAO_LOCAL"):
            group.to_excel(writer, sheet_name=str(local)[:31], index=False)


@app.route("/importar_pdf_para_excel", methods=["GET", "POST"])
@login_required
@security.require_permission("export_rh")
def importar_pdf_para_excel():

    if request.method == "POST":
        file = request.files.get("pdf_file")
        if file:
            with pdfplumber.open(file) as pdf:
                todas_linhas = []
                for page in pdf.pages:
                    table = page.extract_table()
                    if table:
                        todas_linhas.extend(table[1:])

            df = pd.DataFrame(
                todas_linhas,
                columns=["NOME_CPF", "LOTACAO_LOCAL", "FUNCAO_VINCULO", "QUEM_INDICOU"],
            )

            output = io.BytesIO()
            with pd.ExcelWriter(output, engine="xlsxwriter") as writer:
                for local, group in df.groupby("LOTACAO_LOCAL"):
                    sheet_name = str(local)[:31].replace("/", "-")
                    group.to_excel(writer, sheet_name=sheet_name, index=False)

            output.seek(0)
            return Response(
                output,
                mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                headers={
                    "Content-Disposition": "attachment;filename=relatorio_organizado.xlsx"
                },
            )

    return render_template("importar_pdf.html")


@app.route("/importar_pdf", methods=["GET", "POST"])
@login_required
@security.require_permission("export_rh")
def importar_pdf():

    if request.method == "POST":
        file = request.files.get("pdf_file")
        if file:
            with pdfplumber.open(file) as pdf:
                texto_paginas = [page.extract_text() for page in pdf.pages]

            dados = []
            padrao_cpf = r"\d{3}\.\d{3}\.\d{3}-\d{2}"

            for texto in texto_paginas:
                if not texto:
                    continue
                linhas = texto.split("\n")
                for i, linha in enumerate(linhas):
                    if re.search(padrao_cpf, linha):
                        nome = linhas[i - 1].strip() if i > 0 else "N/A"
                        cpf = re.search(padrao_cpf, linha).group()

                        local = linhas[i + 1].strip() if i + 1 < len(linhas) else ""
                        funcao = linhas[i + 2].strip() if i + 2 < len(linhas) else ""

                        dados.append([nome, cpf, local, funcao])

            df = pd.DataFrame(dados, columns=["NOME", "CPF", "LOCAL", "FUNCAO"])

            output = io.BytesIO()
            with pd.ExcelWriter(output, engine="xlsxwriter") as writer:
                for local, group in df.groupby("LOCAL"):
                    nome_aba = str(local)[:31].replace("/", "-").replace("*", "")
                    group.to_excel(
                        writer, sheet_name=nome_aba or "SemLocal", index=False
                    )

            output.seek(0)
            return Response(
                output.getvalue(),
                mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                headers={
                    "Content-Disposition": "attachment;filename=lotoes_organizado.xlsx"
                },
            )

    return render_template("importar_pdf.html")


@app.route("/ponto/<token>", methods=["GET"])
def pagina_ponto(token):
    funcionario = Funcionario.query.filter_by(token_validacao=token).first()
    if not funcionario:
        return render_template(
            "ponto.html",
            funcionario=None,
            erro="Servidor não encontrado ou QRCode inválido.",
        )

    registros = (
        RegistroPonto.query.filter_by(funcionario_id=funcionario.id)
        .order_by(RegistroPonto.data_hora.desc())
        .limit(10)
        .all()
    )
    return render_template(
        "ponto.html", funcionario=funcionario, registros=registros, erro=None
    )


@app.route("/ponto/<token>/registrar", methods=["POST"])
def registrar_ponto(token):
    funcionario = Funcionario.query.filter_by(token_validacao=token).first()
    if not funcionario:
        flash("Servidor não encontrado ou QRCode inválido.", "error")
        return redirect(url_for("pagina_ponto", token=token))

    # --- AJUSTE DE HORÁRIO BRASÍLIA ---
    fuso_br = pytz.timezone('America/Sao_Paulo')
    agora_br = datetime.now(fuso_br).replace(tzinfo=None)

    # Recebe as coordenadas enviadas pelo celular do funcionário
    lat_req = request.form.get("lat")
    lng_req = request.form.get("lng")
    acc = request.form.get("acc") # Precisão do GPS

    # --- INÍCIO DA VALIDAÇÃO DE GEOFENCING ---
    local = funcionario.local_trabalho
    
    if local and local.latitude and local.longitude:
        if not lat_req or not lng_req:
            flash("Localização GPS não capturada. Verifique se o GPS está ativo e se você deu permissão ao navegador.", "error")
            return redirect(url_for("pagina_ponto", token=token))

        try:
            f_lat_req = float(lat_req)
            f_lng_req = float(lng_req)
            f_lat_loc = float(local.latitude)
            f_lng_loc = float(local.longitude)

            distancia_metros = calcular_distancia(f_lat_req, f_lng_req, f_lat_loc, f_lng_loc)
            raio_limite = local.raio_permitido or 50 
            
            print(f"DEBUG PONTO: {funcionario.nome} | Distância: {distancia_metros:.2f}m | Limite: {raio_limite}m")

            if distancia_metros > raio_limite:
                msg_erro = f"FORA DO RAIO: Você está a {int(distancia_metros)}m da unidade. Aproxime-se para bater o ponto (Limite: {raio_limite}m)."
                flash(msg_erro, "error")
                registrar_log("BLOQUEIO_GEOFENCING", f"{funcionario.nome} tentou a {int(distancia_metros)}m")
                return redirect(url_for("pagina_ponto", token=token))
                
        except (ValueError, TypeError) as e:
            print(f"Erro ao calcular distância: {e}")
            flash("Erro ao processar coordenadas de localização.", "error")
            return redirect(url_for("pagina_ponto", token=token))
    else:
        print(f"AVISO: {funcionario.nome} bateu ponto em local sem GPS cadastrado.")

    # --- LÓGICA DE ALTERNÂNCIA E LIMITES COM HORÁRIO CORRETO ---
    hoje_inicio = agora_br.replace(hour=0, minute=0, second=0, microsecond=0)
    hoje_fim = agora_br.replace(hour=23, minute=59, second=59, microsecond=999999)

    registros_hoje = (
        RegistroPonto.query.filter(
            RegistroPonto.funcionario_id == funcionario.id,
            RegistroPonto.data_hora >= hoje_inicio,
            RegistroPonto.data_hora <= hoje_fim,
        )
        .order_by(RegistroPonto.data_hora.desc())
        .all()
    )

    if len(registros_hoje) >= 4:
        flash("Limite diário atingido. Você já registrou 4 batidas hoje.", "error")
        return redirect(url_for("pagina_ponto", token=token))

    ultimo_registro = registros_hoje[0] if registros_hoje else None
    tipo_calculado = "entrada" if not ultimo_registro or ultimo_registro.tipo == "saida" else "saida"

    # --- TRATAMENTO DA FOTO ---
    foto_base64 = request.form.get("foto_base64")
    foto_path_rel = None

    if foto_base64:
        try:
            if "," in foto_base64:
                foto_base64 = foto_base64.split(",", 1)[1]

            foto_bytes = base64.b64decode(foto_base64)
            fotos_dir = os.path.join(app.root_path, "static", "ponto_fotos")
            os.makedirs(fotos_dir, exist_ok=True)
            
            # Nome do arquivo usando o timestamp de Brasília
            filename = f"{funcionario.id}_{agora_br.strftime('%Y%m%d%H%M%S')}.jpg"
            file_path = os.path.join(fotos_dir, filename)
            
            with open(file_path, "wb") as f:
                f.write(foto_bytes)
            foto_path_rel = f"ponto_fotos/{filename}"
        except Exception as e:
            print(f"Erro ao salvar foto: {e}")

    # --- GRAVAÇÃO NO BANCO ---
    try:
        registro = RegistroPonto(
            funcionario_id=funcionario.id,
            data_hora=agora_br, # Salvando com o horário corrigido
            tipo=tipo_calculado,
            latitude=float(lat_req) if lat_req else None,
            longitude=float(lng_req) if lng_req else None,
            precisao=float(acc) if acc else None,
            foto_path=foto_path_rel,
        )
        db.session.add(registro)
        db.session.commit()
        
        registrar_log(f"PONTO_{tipo_calculado.upper()}", funcionario.nome)
        flash(f"Ponto de {tipo_calculado.upper()} registrado com sucesso!", "success")
    except Exception as e:
        db.session.rollback()
        flash("Erro ao gravar no banco de dados.", "error")
        print(f"Erro ao salvar registro de ponto: {e}")

    return redirect(url_for("pagina_ponto", token=token))


@app.route("/gerar_rescisao_excluir/<int:id>", methods=["GET", "POST"])
@login_required
@security.require_permission("manage_rescisoes")
def gerar_rescisao_excluir(id):
    funcionario = db.session.get(Funcionario, id)
    if not funcionario:
        flash("Funcionário não encontrado", "error")
        return redirect(url_for("sistema"))
    if not security.can_access_record(current_user, funcionario):
        registrar_violacao_acesso(f"Rescisao rapida funcionario_id={id}")
        flash("Acesso negado: servidor pertence a outra secretaria.", "error")
        return redirect(url_for("sistema"))

    try:
        dt_sai = funcionario.dt_termino if funcionario.dt_termino else date.today()
        motivo_desl = (request.form.get("motivo_desligamento") or "").strip() or exercicios_service.MOTIVOS_DESLIGAMENTO[0]
        local_nome_snap = funcionario.local_trabalho.nome if funcionario.local_trabalho else (funcionario.lotacao or "Não Definido")
        nova_rescisao = RescisaoHistorico(
            secretaria_id=funcionario.secretaria_id,
            funcionario_id=funcionario.id,
            ano_exercicio=dt_sai.year if dt_sai else date.today().year,
            local_trabalho=local_nome_snap,
            nome=funcionario.nome,
            cpf=funcionario.cpf,
            rg=funcionario.rg,
            endereco=funcionario.endereco,
            funcao=funcionario.funcao.nome if funcionario.funcao else "N/A",
            num_contrato=funcionario.num_vinculo,
            motivo_desligamento=motivo_desl,
            data_inicio=funcionario.dt_inicio,
            data_saida=dt_sai,
        )
        db.session.add(nova_rescisao)
        db.session.flush()

        exercicios_service.registrar_snapshot_rescisao(
            db=db,
            models={"HistoricoVinculoExercicio": HistoricoVinculoExercicio},
            funcionario=funcionario,
            dt_inicio=funcionario.dt_inicio,
            dt_saida=dt_sai,
            user_id=current_user.id,
            rescisao_id=nova_rescisao.id,
            motivo_desligamento=motivo_desl,
        )

        dados_doc = {
            "nome": funcionario.nome,
            "funcao": funcionario.funcao.nome if funcionario.funcao else "N/A",
            "data_inicio": funcionario.dt_inicio,
            "data_saida": dt_sai,
            "cpf": funcionario.cpf,
            "rg": funcionario.rg,
            "endereco": funcionario.endereco,
            "num_contrato": funcionario.num_vinculo,
        }

        registrar_log("RESCISAO DE SERVIDOR", funcionario.nome, secretaria_id=funcionario.secretaria_id)

        funcionario.ativo = False
        if not funcionario.dt_termino:
            funcionario.dt_termino = dt_sai
        db.session.commit()

        fuso_br = pytz.timezone('America/Sao_Paulo')
        agora_br = datetime.now(fuso_br).replace(tzinfo=None)

        return render_template(
            "recisao_documento.html",
            f=dados_doc,
            data_atual=agora_br,
            assinatura_gestor=obter_assinatura_oficial_secretaria(funcionario.secretaria_id),
        )

    except Exception as e:
        db.session.rollback()
        print(f"Erro ao processar rescisão: {e}")
        flash("Erro ao processar rescisão no banco de dados.", "error")
        return redirect(url_for("sistema"))


########### PONTO ELETRONICO ####################
def _agora_brasilia():
    fuso_br = pytz.timezone("America/Sao_Paulo")
    return datetime.now(fuso_br).replace(tzinfo=None)


def _obter_foto_referencia_servidor(func_obj):
    """Retorna a melhor foto de referência do servidor (foto_biometria ou fallback para foto_3x4_b64)."""
    if not func_obj:
        return None
    for campo in ("foto_biometria", "foto_3x4_b64"):
        raw = getattr(func_obj, campo, None)
        if raw and isinstance(raw, str) and len(raw.strip()) > 100:
            val = raw.strip()
            if not val.startswith("data:image"):
                val = "data:image/jpeg;base64," + val
            return val
    return None


def _normalizar_um_descriptor(desc):
    """Valida e compacta um vetor facial de 128 floats (face-api.js)."""
    if not isinstance(desc, (list, tuple)) or len(desc) != 128:
        return None
    out = []
    for v in desc:
        try:
            f = float(v)
        except (TypeError, ValueError):
            return None
        if not math.isfinite(f):
            return None
        out.append(round(f, 6))
    return out


def _parse_face_descriptors(raw_text):
    """Lê face_descriptor do banco suportando 1 vetor [128] ou lista [[128], ...]."""
    if not raw_text:
        return []
    try:
        data = json.loads(raw_text) if isinstance(raw_text, str) else raw_text
    except Exception:
        return []
    if not isinstance(data, list) or not data:
        return []
    # Formato antigo/único: lista direta de 128 números
    if isinstance(data[0], (int, float)):
        unico = _normalizar_um_descriptor(data)
        return [unico] if unico else []
    # Formato multi-descritor: lista de listas (até 3)
    res = []
    for item in data:
        norm = _normalizar_um_descriptor(item)
        if norm:
            res.append(norm)
        if len(res) >= 3:
            break
    return res


def _gerar_ticket_horario_ponto(local_id=None):
    """Gera um ticket assinado (HMAC-SHA256) com o horário oficial de Brasília no início da tentativa."""
    agora = _agora_brasilia()
    payload = {
        "h": agora.strftime("%Y-%m-%dT%H:%M:%S"),
        "e": int(datetime.utcnow().timestamp()),
        "l": str(local_id or ""),
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    chave = str(app.config.get("SECRET_KEY", "chave_secreta_local")).encode("utf-8")
    sig = hmac.new(chave, b64.encode("ascii"), digestmod="sha256").hexdigest()[:32]
    return f"{b64}.{sig}", agora


def _validar_ticket_horario_ponto(ticket, max_idade_seg=120):
    """Valida ticket de horário oficial. Retorna datetime de Brasília se válido dentro da janela."""
    if not ticket or not isinstance(ticket, str) or "." not in ticket:
        return None
    try:
        b64, sig = ticket.split(".", 1)
        chave = str(app.config.get("SECRET_KEY", "chave_secreta_local")).encode("utf-8")
        esperado = hmac.new(chave, b64.encode("ascii"), digestmod="sha256").hexdigest()[:32]
        if not hmac.compare_digest(sig, esperado):
            return None
        pad = "=" * ((4 - len(b64) % 4) % 4)
        payload = json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))
        epoch_ticket = int(payload.get("e", 0))
        epoch_agora = int(datetime.utcnow().timestamp())
        idade = epoch_agora - epoch_ticket
        if idade < -5 or idade > max_idade_seg:
            return None
        return datetime.strptime(payload["h"], "%Y-%m-%dT%H:%M:%S")
    except Exception:
        return None


@app.route("/ponto/ticket_horario", methods=["GET", "POST"])
def ponto_ticket_horario():
    """Emite carimbo de horário oficial no início da tentativa para não prejudicar o servidor."""
    local_id = request.args.get("local_id")
    if not local_id and request.is_json:
        local_id = (request.get_json(silent=True) or {}).get("local_id")
    ticket, agora = _gerar_ticket_horario_ponto(local_id=local_id)
    return jsonify({
        "ok": True,
        "ticket": ticket,
        "hora_iso": agora.strftime("%Y-%m-%dT%H:%M:%S"),
        "hora_exibicao": agora.strftime("%H:%M:%S"),
        "hora_curta": agora.strftime("%H:%M"),
        "server_epoch_ms": int(datetime.utcnow().timestamp() * 1000),
        "validade_segundos": 120,
    })


@app.route("/ponto/api/foto_legado/<int:func_id>", methods=["GET"])
def ponto_api_foto_legado(func_id):
    """Retorna foto de referência (biometria ou 3x4) apenas para servidores que ainda não têm face_descriptor."""
    func_obj = db.session.get(Funcionario, func_id)
    foto_ref = _obter_foto_referencia_servidor(func_obj)
    if not func_obj or not foto_ref:
        return jsonify({"ok": False, "erro": "Foto não encontrada"}), 404
    if _parse_face_descriptors(func_obj.face_descriptor):
        return jsonify({"ok": True, "ja_possui_descritor": True, "descriptors": _parse_face_descriptors(func_obj.face_descriptor)})
    return jsonify({"ok": True, "id": func_obj.id, "foto": foto_ref})


@app.route("/ponto/api/cache_descritor", methods=["POST"])
def ponto_api_cache_descritor():
    """Auto-migração segura: grava o face_descriptor somente se o servidor tiver foto e ainda não tiver descritor."""
    dados = request.get_json(silent=True) or {}
    func_id = dados.get("id")
    desc = _normalizar_um_descriptor(dados.get("descriptor"))
    if not func_id or not desc:
        return jsonify({"ok": False, "erro": "Dados inválidos"}), 400
    try:
        func_obj = db.session.get(Funcionario, int(func_id))
    except (TypeError, ValueError):
        return jsonify({"ok": False, "erro": "ID inválido"}), 400
    if not func_obj or not _obter_foto_referencia_servidor(func_obj):
        return jsonify({"ok": False, "erro": "Servidor sem foto cadastrada"}), 404
    if _parse_face_descriptors(func_obj.face_descriptor):
        return jsonify({"ok": True, "status": "ja_existente"})
    func_obj.face_descriptor = json.dumps([desc], separators=(",", ":"))
    func_obj.face_descriptor_atualizado_em = _agora_brasilia()
    db.session.commit()
    return jsonify({"ok": True, "status": "salvo"})


@app.route("/ponto/api/buscar_candidatos", methods=["GET"])
def ponto_api_buscar_candidatos():
    """Busca rápida 1:1 por CPF completo ou 4 últimos dígitos (para celular próprio ou totem)."""
    termo = "".join(filter(str.isdigit, request.args.get("termo", "")))
    local_id = request.args.get("local_id")
    if len(termo) < 4:
        return jsonify({"ok": True, "candidatos": []})

    query = Funcionario.query.filter((Funcionario.ativo == True) | (Funcionario.ativo.is_(None)))
    if local_id:
        try:
            lid = int(local_id)
            prof_ids = [
                r[0]
                for r in db.session.query(ProfessorLotacaoPedagogica.funcionario_id)
                .filter_by(local_trabalho_id=lid, ativo=True)
                .distinct()
                .all()
            ]
            query = query.filter((Funcionario.local_trabalho_id == lid) | (Funcionario.id.in_(prof_ids)))
        except (TypeError, ValueError):
            pass

    candidatos = []
    for s in query.order_by(Funcionario.nome).all():
        cpf_dig = "".join(filter(str.isdigit, s.cpf or ""))
        if not cpf_dig:
            continue
        match = (len(termo) == 11 and cpf_dig == termo) or (len(termo) <= 6 and cpf_dig.endswith(termo))
        if match:
            descs = _parse_face_descriptors(s.face_descriptor)
            candidatos.append({
                "id": str(s.id),
                "nome": s.nome,
                "cpf_ult4": cpf_dig[-4:],
                "descriptors": descs,
                "precisa_extrair": bool(not descs and _obter_foto_referencia_servidor(s)),
            })
        if len(candidatos) >= 8:
            break
    return jsonify({"ok": True, "candidatos": candidatos})


@app.route("/ponto/registrar_facial", methods=["POST"])
def registrar_ponto_facial():
    quer_json = (
        request.is_json
        or request.headers.get("X-Requested-With") == "fetch"
        or "application/json" in (request.headers.get("Accept") or "")
    )
    dados = request.get_json(silent=True) if request.is_json else request.form

    def responder(ok, msg, status_http=200, extra=None):
        if quer_json:
            payload = {"ok": ok, "mensagem": msg}
            if extra:
                payload.update(extra)
            return jsonify(payload), status_http
        flash(msg, "success" if ok else "error")
        return redirect(url_for("ponto_portal", local_id=local_batida_id))

    cpf_informado = (dados.get("cpf") or "").strip()
    ultimos4_informado = "".join(filter(str.isdigit, str(dados.get("ultimos4") or "")))
    lat = dados.get("lat")
    lng = dados.get("lng")
    acc = dados.get("acc")
    foto_base64 = dados.get("foto_base64")
    local_batida_id = dados.get("local_id")
    ticket_horario = dados.get("ticket_horario")
    origem_req = (dados.get("origem_validacao") or "").strip().upper()
    confianca_raw = dados.get("confianca_facial")
    offline_ts_raw = (dados.get("offline_timestamp") or "").strip()

    agora_br = _agora_brasilia()

    # 1. Identificação do Funcionário
    funcionario = None
    id_facial = dados.get("funcionario_id")

    if id_facial and str(id_facial) not in ("", "None", "null", "undefined"):
        try:
            funcionario = db.session.get(Funcionario, int(id_facial))
        except (ValueError, TypeError):
            return responder(False, "Identificação inválida recebida pelo sistema.", 400)
    elif cpf_informado:
        cpf_limpo = "".join(filter(str.isdigit, cpf_informado))
        funcionario = Funcionario.query.filter(
            (Funcionario.cpf == cpf_informado)
            | (Funcionario.cpf == cpf_limpo)
            | (Funcionario.cpf_limpo == cpf_limpo)
        ).first()
    elif len(ultimos4_informado) == 4:
        q = Funcionario.query.filter((Funcionario.ativo == True) | (Funcionario.ativo.is_(None)))
        if local_batida_id:
            try:
                lid = int(local_batida_id)
                prof_ids = [
                    r[0]
                    for r in db.session.query(ProfessorLotacaoPedagogica.funcionario_id)
                    .filter_by(local_trabalho_id=lid, ativo=True)
                    .distinct()
                    .all()
                ]
                q = q.filter((Funcionario.local_trabalho_id == lid) | (Funcionario.id.in_(prof_ids)))
            except (ValueError, TypeError):
                pass
        matches = [
            f for f in q.all()
            if "".join(filter(str.isdigit, f.cpf or "")).endswith(ultimos4_informado)
        ]
        if len(matches) == 1:
            funcionario = matches[0]
        elif len(matches) > 1:
            return responder(
                False,
                "Mais de um servidor possui esses 4 dígitos finais. Informe o CPF completo ou selecione seu nome.",
                409,
                {"candidatos": [{"id": str(m.id), "nome": m.nome} for m in matches[:6]]},
            )
    else:
        return responder(False, "Nenhum servidor identificado. Aguarde o reconhecimento ou informe seu CPF.", 400)

    if not funcionario:
        return responder(False, "Servidor não localizado. Verifique os dados ou procure o RH.", 404)

    # ==============================================================================
    # GEOFENCING BASEADO NA FICHA DO SERVIDOR (A FONTE DA VERDADE)
    # ==============================================================================
    local_de_trabalho_correto = funcionario.local_trabalho
    if not local_de_trabalho_correto:
        return responder(False, "Acesso Negado: Você não possui um Local de Trabalho configurado na sua ficha.", 403)

    if local_de_trabalho_correto.latitude and local_de_trabalho_correto.longitude:
        if not (-90 <= local_de_trabalho_correto.latitude <= 90) or not (-180 <= local_de_trabalho_correto.longitude <= 180):
            print(f"AVISO: Coordenadas de '{local_de_trabalho_correto.nome}' inválidas no banco. Ponto liberado.")
        else:
            if not lat or not lng:
                return responder(False, "GPS não detectado. Ative a localização para registrar o ponto.", 400)

            distancia = calcular_distancia(
                float(lat), float(lng),
                local_de_trabalho_correto.latitude, local_de_trabalho_correto.longitude
            )
            raio = local_de_trabalho_correto.raio_permitido or 50

            if distancia > raio:
                registrar_log("TENTATIVA_FORA_RAIO", f"{funcionario.nome} longe de {local_de_trabalho_correto.nome} ({int(distancia)}m)")
                return responder(
                    False,
                    f"Acesso Negado: Você precisa estar dentro de '{local_de_trabalho_correto.nome}' para bater o ponto (distância atual: {int(distancia)}m).",
                    403,
                )

    # ==============================================================================
    # TRAVA DE HORÁRIO OFICIAL (NÃO PREJUDICA O SERVIDOR EM CASO DE DEMORA TÉCNICA)
    # ==============================================================================
    hora_inicio_validada = _validar_ticket_horario_ponto(ticket_horario, max_idade_seg=120)
    data_hora_registro = agora_br
    atraso_protegido_seg = 0

    if origem_req == "OFFLINE_PENDENTE" and offline_ts_raw:
        try:
            dt_off = datetime.strptime(offline_ts_raw[:19], "%Y-%m-%dT%H:%M:%S")
            diff_off = (agora_br - dt_off).total_seconds()
            if -120 <= diff_off <= 86400:
                data_hora_registro = dt_off
                hora_inicio_validada = dt_off
        except Exception:
            pass
    elif hora_inicio_validada:
        diff_seg = (agora_br - hora_inicio_validada).total_seconds()
        if 0 <= diff_seg <= 120:
            data_hora_registro = hora_inicio_validada
            atraso_protegido_seg = int(round(diff_seg))

    # --- LÓGICA DE ALTERNÂNCIA, ANTI-DUPLICIDADE E LIMITES ---
    hoje_inicio = data_hora_registro.replace(hour=0, minute=0, second=0, microsecond=0)
    hoje_fim = data_hora_registro.replace(hour=23, minute=59, second=59, microsecond=999999)

    registros_hoje = (
        RegistroPonto.query.filter(
            RegistroPonto.funcionario_id == funcionario.id,
            RegistroPonto.data_hora >= hoje_inicio,
            RegistroPonto.data_hora <= hoje_fim,
        )
        .order_by(RegistroPonto.data_hora.desc())
        .all()
    )

    if registros_hoje:
        seg_desde_ultimo = abs((data_hora_registro - registros_hoje[0].data_hora).total_seconds())
        if seg_desde_ultimo < 60:
            return responder(
                True,
                f"Seu ponto de {registros_hoje[0].tipo.upper()} já foi registrado há poucos segundos ({registros_hoje[0].data_hora.strftime('%H:%M:%S')}).",
                200,
                {
                    "duplicado_evitado": True,
                    "tipo": registros_hoje[0].tipo,
                    "servidor_nome": funcionario.nome,
                    "hora_registro": registros_hoje[0].data_hora.strftime("%H:%M"),
                    "hora_completa": registros_hoje[0].data_hora.strftime("%H:%M:%S"),
                    "origem_validacao": registros_hoje[0].origem_validacao or "FACIAL_CONFIRMADA",
                    "status_validacao": registros_hoje[0].status_validacao or "VALIDADO",
                    "atraso_protegido_seg": 0,
                },
            )

    if len(registros_hoje) >= 4:
        return responder(False, "Limite diário atingido. Você já registrou 4 batidas de ponto hoje.", 400)

    tipo_atual = "entrada" if not registros_hoje or registros_hoje[0].tipo == "saida" else "saida"

    # Define origem e status de auditoria
    origens_validas = {"FACIAL_CONFIRMADA", "FACIAL_1_1", "CONTINGENCIA_PENDENTE", "OFFLINE_PENDENTE"}
    if origem_req in origens_validas:
        origem_final = origem_req
    elif cpf_informado or ultimos4_informado:
        origem_final = "CONTINGENCIA_PENDENTE"
    else:
        origem_final = "FACIAL_CONFIRMADA"

    status_final = "VALIDADO" if origem_final in ("FACIAL_CONFIRMADA", "FACIAL_1_1") else "PENDENTE_RH"

    confianca_val = None
    if confianca_raw not in (None, "", "None"):
        try:
            confianca_val = round(float(confianca_raw), 4)
        except (TypeError, ValueError):
            confianca_val = None

    # Auto-aprendizado seguro: se reconheceu com alta confiança (dist <= 0.44) e o servidor
    # ainda tem menos de 3 descritores, aprende a iluminação real do local automaticamente!
    novo_desc_raw = dados.get("descriptor_capturado")
    if (
        origem_final in ("FACIAL_CONFIRMADA", "FACIAL_1_1")
        and confianca_val is not None
        and confianca_val <= 0.44
        and novo_desc_raw
    ):
        desc_ok = _normalizar_um_descriptor(novo_desc_raw)
        if desc_ok:
            atuais = _parse_face_descriptors(funcionario.face_descriptor)
            if 0 < len(atuais) < 3:
                # Só adiciona se trouxer variação útil (distância mínima >= 0.22 dos existentes)
                min_dist = min(
                    math.sqrt(sum((a - b) ** 2 for a, b in zip(desc_ok, ex)))
                    for ex in atuais
                )
                if min_dist >= 0.22:
                    atuais.append(desc_ok)
                    funcionario.face_descriptor = json.dumps(atuais, separators=(",", ":"))
                    funcionario.face_descriptor_atualizado_em = agora_br

    precisao_val = None
    if acc not in (None, "", "None"):
        try:
            precisao_val = float(acc)
        except (TypeError, ValueError):
            precisao_val = None

    # --- SALVAMENTO DA FOTO ---
    foto_path_rel = None
    if foto_base64:
        try:
            foto_limpa = foto_base64.split(",", 1)[1] if "," in foto_base64 else foto_base64
            foto_bytes = base64.b64decode(foto_limpa)
            fotos_dir = os.path.join(app.root_path, "static", "ponto_fotos")
            os.makedirs(fotos_dir, exist_ok=True)
            filename = f"ponto_{funcionario.id}_{agora_br.strftime('%Y%m%d%H%M%S')}.jpg"
            file_path = os.path.join(fotos_dir, filename)
            with open(file_path, "wb") as f:
                f.write(foto_bytes)
            foto_path_rel = f"ponto_fotos/{filename}"
        except Exception as e:
            print(f"Erro ao salvar foto: {e}")

    # --- GRAVAÇÃO DO REGISTRO ---
    try:
        novo_registro = RegistroPonto(
            funcionario_id=funcionario.id,
            data_hora=data_hora_registro,
            tipo=tipo_atual,
            latitude=float(lat) if lat else None,
            longitude=float(lng) if lng else None,
            precisao=precisao_val,
            foto_path=foto_path_rel,
            origem_validacao=origem_final,
            status_validacao=status_final,
            confianca_facial=confianca_val,
            hora_inicio_tentativa=hora_inicio_validada or data_hora_registro,
            hora_confirmacao=agora_br,
        )
        db.session.add(novo_registro)
        db.session.commit()

        obs_log = f"{funcionario.nome} em {local_de_trabalho_correto.nome} [{origem_final}]"
        if atraso_protegido_seg > 0:
            obs_log += f" (horário preservado -{atraso_protegido_seg}s)"
        registrar_log(f"PONTO {tipo_atual.upper()}", obs_log)

        msg_sucesso = f"Ponto de {tipo_atual.upper()} registrado com sucesso!"
        if status_final == "PENDENTE_RH":
            msg_sucesso = f"Ponto de {tipo_atual.upper()} garantido! Foto enviada para conferência rápida do RH."

        return responder(
            True,
            msg_sucesso,
            200,
            {
                "tipo": tipo_atual,
                "servidor_nome": funcionario.nome,
                "servidor_id": str(funcionario.id),
                "hora_registro": data_hora_registro.strftime("%H:%M"),
                "hora_completa": data_hora_registro.strftime("%H:%M:%S"),
                "hora_confirmacao": agora_br.strftime("%H:%M:%S"),
                "origem_validacao": origem_final,
                "status_validacao": status_final,
                "atraso_protegido_seg": atraso_protegido_seg,
            },
        )
    except Exception as e:
        db.session.rollback()
        print(f"Erro ao gravar ponto: {e}")
        return responder(False, "Erro ao gravar no banco de dados. Tente novamente.", 500)


@app.route("/admin/ponto/escola/<int:local_id>")
@login_required
@security.require_permission("view_ponto")
def ponto_por_escola(local_id):
    escola = db.session.get(LocalTrabalho, local_id)
    if not escola or not security.can_access_record(current_user, escola):
        registrar_violacao_acesso(f"Ponto por unidade local_id={local_id}")
        flash("Acesso negado: unidade fora do seu escopo.", "error")
        return redirect(url_for(security.get_default_home_endpoint(current_user)))

    servidores = (
        security.scope_query(
            Funcionario.query.filter_by(local_trabalho_id=local_id),
            Funcionario,
            current_user,
        )
        .order_by(Funcionario.nome)
        .all()
    )

    mes_selecionado = request.args.get("mes", datetime.now().strftime("%Y-%m"))

    return render_template(
        "ponto_escola.html", escola=escola, servidores=servidores, mes=mes_selecionado
    )


@app.route("/admin/ponto/gerar_pdf/<int:func_id>")
@login_required
@security.require_permission("view_ponto")
def gerar_relatorio_frequencia(func_id):
    mes_ref = request.args.get("mes", datetime.now().strftime("%Y-%m"))
    ano, mes = map(int, mes_ref.split("-"))

    funcionario = db.session.get(Funcionario, func_id)
    if not funcionario:
        return "Servidor não encontrado", 404
    if not security.can_access_record(current_user, funcionario):
        registrar_violacao_acesso(f"Relatorio frequencia funcionario_id={func_id}")
        return "Acesso negado", 403
    # Busca todos os pontos do servidor no mês
    registros = (
        RegistroPonto.query.filter(
            RegistroPonto.funcionario_id == func_id,
            func.extract("month", RegistroPonto.data_hora) == mes,
            func.extract("year", RegistroPonto.data_hora) == ano,
        )
        .order_by(RegistroPonto.data_hora.asc())
        .all()
    )

    # Organiza os pontos por dia
    pontos_por_dia = {}
    for r in registros:
        dia = r.data_hora.day
        if dia not in pontos_por_dia:
            pontos_por_dia[dia] = []
        pontos_por_dia[dia].append(r)

    # Busca atestados/justificativas aprovadas do servidor
    atestados_aprovados = JustificativaFalta.query.filter_by(
        funcionario_id=func_id,
        status="APROVADO"
    ).all()

    # Mapeia os dias com atestado aprovado
    dias_atestado = set()
    for just in atestados_aprovados:
        if just.data_inicio_afastamento:
            dias_lib = just.dias_liberados_municipio or just.dias_solicitados or 1
            for d_offset in range(dias_lib):
                dt_afast = just.data_inicio_afastamento + timedelta(days=d_offset)
                if dt_afast.year == ano and dt_afast.month == mes:
                    dias_atestado.add(dt_afast.day)

    # Gera a lista de todos os dias do mês para o relatório
    import calendar

    _, ultimo_dia = calendar.monthrange(ano, mes)

    dias_trabalhados = 0
    dias_faltosos = 0
    dias_abonados = 0
    folha_mensal = []

    for dia in range(1, ultimo_dia + 1):
        data_atual = date(ano, mes, dia)
        dia_semana = data_atual.weekday()  # 0=Segunda, 6=Domingo

        batidas = pontos_por_dia.get(dia, [])
        tem_atestado = dia in dias_atestado

        if batidas:
            status = "PRESENÇA"
        elif tem_atestado:
            status = "ATESTADO (ABONADO)"
        elif dia_semana < 5:
            status = "FALTA"
        else:
            status = "FINAL DE SEMANA"

        # Lógica de Faltas: Se for dia útil (seg a sex)
        if dia_semana < 5:
            if batidas:
                dias_trabalhados += 1
            elif tem_atestado:
                dias_abonados += 1
            else:
                dias_faltosos += 1

        folha_mensal.append(
            {
                "dia": data_atual.strftime("%d/%m/%Y"),
                "dia_nome": ["Seg", "Ter", "Qua", "Qui", "Sex", "Sáb", "Dom"][
                    dia_semana
                ],
                "batidas": batidas,
                "status": status,
            }
        )

    return render_template(
        "relatorio_frequencia_pdf.html",
        f=funcionario,
        folha=folha_mensal,
        resumo={
            "trabalhados": dias_trabalhados,
            "faltas": dias_faltosos,
            "abonados": dias_abonados,
            "mes": mes_ref,
        },
        assinatura_gestor=obter_assinatura_oficial_secretaria(funcionario.secretaria_id),
    )


def calcular_distancia(lat1, lon1, lat2, lon2):
    """Calcula a distância em metros entre duas coordenadas de GPS (Haversine)."""
    try:
        R = 6371000  # Raio da Terra em metros
        phi1, phi2 = math.radians(float(lat1)), math.radians(float(lat2))
        delta_phi = math.radians(float(lat2) - float(lat1))
        delta_lambda = math.radians(float(lon2) - float(lon1))
        a = math.sin(delta_phi / 2.0) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(delta_lambda / 2.0) ** 2
        c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
        return R * c
    except (TypeError, ValueError):
        return float('inf') # Se der erro matemático, joga distância infinita

@app.route("/admin/salvar_biometria", methods=["POST"])
@login_required
@security.require_permission("manage_biometria", api=True)
def salvar_biometria():
    dados = request.json or {}
    funcionario_id = dados.get("id")
    foto_base64 = dados.get("foto")
    descriptor_raw = dados.get("descriptor")
    modo = (dados.get("modo") or "substituir").strip().lower()

    funcionario = db.session.get(Funcionario, funcionario_id)
    if not funcionario:
        return {"error": "Funcionário não encontrado"}, 404

    if not security.can_access_record(current_user, funcionario):
        registrar_violacao_acesso(f"Biometria funcionario_id={funcionario_id}")
        return {"error": "Não autorizado"}, 403

    if foto_base64 and modo != "adicionar":
        funcionario.foto_biometria = foto_base64
    elif foto_base64 and not funcionario.foto_biometria:
        funcionario.foto_biometria = foto_base64

    desc_norm = _normalizar_um_descriptor(descriptor_raw)
    lista_final = _parse_face_descriptors(funcionario.face_descriptor)

    if desc_norm:
        if modo == "adicionar":
            lista_final.append(desc_norm)
            if len(lista_final) > 3:
                lista_final = lista_final[-3:]
        else:
            lista_final = [desc_norm]
        funcionario.face_descriptor = json.dumps(lista_final, separators=(",", ":"))
        funcionario.face_descriptor_atualizado_em = _agora_brasilia()
    elif modo == "substituir" and foto_base64:
        # Se a foto mudou mas o navegador não conseguiu extrair o descritor, limpa o antigo para reprocessar
        funcionario.face_descriptor = None
        funcionario.face_descriptor_atualizado_em = None
        lista_final = []

    db.session.commit()
    registrar_log(
        "MAPEAMENTO_FACIAL",
        f"{funcionario.nome} ({len(lista_final)} descritor(es) biométrico(s))",
        secretaria_id=funcionario.secretaria_id,
    )
    return {
        "status": "sucesso",
        "qtd_descritores": len(lista_final),
        "possui_descritor": len(lista_final) > 0,
    }


@app.route("/admin/salvar_descritor_lote", methods=["POST"])
@login_required
@security.require_permission("manage_biometria", api=True)
def salvar_descritor_lote():
    """Salva descritores faciais gerados em lote na tela de Mapeamento Biométrico."""
    dados = request.get_json(silent=True) or {}
    itens = dados.get("itens")
    if itens is None and dados.get("id"):
        itens = [{"id": dados.get("id"), "descriptor": dados.get("descriptor")}]
    if not isinstance(itens, list):
        return jsonify({"ok": False, "error": "Formato inválido"}), 400

    forcar = bool(dados.get("forcar", False))
    salvos = 0
    agora = _agora_brasilia()
    for item in itens:
        fid = item.get("id")
        desc = _normalizar_um_descriptor(item.get("descriptor"))
        if not fid or not desc:
            continue
        try:
            func_obj = db.session.get(Funcionario, int(fid))
        except (TypeError, ValueError):
            continue
        if not func_obj or not security.can_access_record(current_user, func_obj):
            continue
        existentes = _parse_face_descriptors(func_obj.face_descriptor)
        if forcar or not existentes:
            func_obj.face_descriptor = json.dumps([desc], separators=(",", ":"))
            func_obj.face_descriptor_atualizado_em = agora
            salvos += 1

    if salvos > 0:
        db.session.commit()
        registrar_log("OTIMIZACAO_BIOMETRIA_LOTE", f"{salvos} descritores pré-calculados salvos")
    return jsonify({"ok": True, "salvos": salvos})


@app.route("/ponto-facial")
def ponto_portal():
    """Página principal do portal de ponto facial/coletivo (query projetada ultraleve — não baixa fotos do banco)."""
    local_id = request.args.get("local_id")
    local_atual = None

    # Query projetada: traz APENAS colunas leves + flags booleanas se existe foto (evita trafegar MBs de fotos do PostgreSQL!)
    cols = (
        Funcionario.id,
        Funcionario.nome,
        Funcionario.cpf,
        Funcionario.face_descriptor,
        (func.length(func.coalesce(Funcionario.foto_biometria, "")) > 100).label("tem_bio"),
        (func.length(func.coalesce(Funcionario.foto_3x4_b64, "")) > 100).label("tem_3x4"),
    )
    base_q = db.session.query(*cols).filter((Funcionario.ativo == True) | (Funcionario.ativo.is_(None)))

    if local_id:
        try:
            local_id_int = int(local_id)
        except Exception:
            local_id_int = None
        if local_id_int:
            local_atual = db.session.get(LocalTrabalho, local_id_int)
            if local_atual:
                prof_ids_extra = [
                    r[0]
                    for r in db.session.query(ProfessorLotacaoPedagogica.funcionario_id)
                    .filter_by(local_trabalho_id=local_id_int, ativo=True)
                    .distinct()
                    .all()
                ]
                filtro_local = (Funcionario.local_trabalho_id == local_id_int)
                if prof_ids_extra:
                    filtro_local = filtro_local | (Funcionario.id.in_(prof_ids_extra))
                linhas = base_q.filter(filtro_local).order_by(Funcionario.nome).all()
            else:
                flash("Unidade de trabalho não encontrada ou QR Code inválido.", "error")
                local_id = None
                linhas = base_q.order_by(Funcionario.nome).all()
        else:
            local_id = None
            linhas = base_q.order_by(Funcionario.nome).all()
    else:
        linhas = base_q.order_by(Funcionario.nome).all()

    servidores_payload = []
    total_com_descritor = 0
    total_pendentes_extracao = 0

    for row in linhas:
        descs = _parse_face_descriptors(row.face_descriptor)
        cpf_dig = "".join(filter(str.isdigit, row.cpf or ""))
        tem_foto = bool(row.tem_bio or row.tem_3x4)
        precisa_extrair = bool(not descs and tem_foto)
        if descs:
            total_com_descritor += 1
        elif precisa_extrair:
            total_pendentes_extracao += 1
        servidores_payload.append({
            "id": str(row.id),
            "nome": row.nome,
            "cpf_ult4": cpf_dig[-4:] if len(cpf_dig) >= 4 else "",
            "descriptors": descs,
            "precisa_extrair": precisa_extrair,
        })

    return render_template(
        "ponto_portal.html",
        servidores_payload=servidores_payload,
        total_com_descritor=total_com_descritor,
        total_pendentes_extracao=total_pendentes_extracao,
        local_id_selecionado=local_id,
        local_atual_nome=local_atual.nome if local_atual else "Todas as Unidades",
    )

@app.route("/reimprimir_rescisao/<int:id>")
@login_required
@security.require_permission("view_rescisoes")
def reimprimir_rescisao(id):
    rescisao = db.session.get(RescisaoHistorico, id)
    if not rescisao:
        flash("Registro de rescisão não encontrado.", "error")
        return redirect(url_for("pagina_recisoes"))
    if not security.can_access_record(current_user, rescisao):
        registrar_violacao_acesso(f"Reimprimir rescisao_id={id}")
        flash("Acesso negado: registro pertence a outra secretaria.", "error")
        return redirect(url_for("pagina_recisoes"))

    dados_doc = {
        "nome": rescisao.nome,
        "funcao": rescisao.funcao,
        "data_inicio": rescisao.data_inicio,
        "data_saida": rescisao.data_saida,
        "cpf": rescisao.cpf,
        "rg": rescisao.rg,
        "endereco": rescisao.endereco,
        "num_contrato": rescisao.num_contrato
    }

    fuso_br = pytz.timezone('America/Sao_Paulo')
    agora_br = datetime.now(fuso_br).replace(tzinfo=None)

    return render_template(
        "recisao_documento.html",
        f=dados_doc,
        data_atual=agora_br,
        assinatura_gestor=obter_assinatura_oficial_secretaria(rescisao.secretaria_id),
    )

@app.route("/api/salvar_dados_rescisao", methods=["POST"])
@login_required
@security.require_permission("manage_rescisoes", api=True)
def api_salvar_dados_rescisao():
    """Rota API para salvar as edições de histórico via AJAX sem recarregar a tela"""
    try:
        data = request.get_json() or {}
        rescisao_id = data.get("id")
        rescisao = db.session.get(RescisaoHistorico, rescisao_id)

        if not rescisao:
            return {"success": False, "message": "Registro não encontrado"}, 404
        if not security.can_access_record(current_user, rescisao):
            registrar_violacao_acesso(f"Editar rescisao_id={rescisao_id}")
            return {"success": False, "message": "Acesso negado: registro pertence a outra secretaria."}, 403

        rescisao.rg = data.get("rg")
        rescisao.endereco = data.get("endereco")
        rescisao.num_contrato = data.get("num_contrato")

        db.session.commit()
        registrar_log("ATUALIZOU DADOS HISTORICOS RESCISAO", rescisao.nome, secretaria_id=rescisao.secretaria_id)
        return {"success": True}
    except Exception as e:
        db.session.rollback()
        return {"success": False, "message": str(e)}, 500
    
@app.route('/relatorio-geral')
@login_required
@security.require_permission("export_rh")
def relatorio_pessoal():
    funcionarios = security.scope_query(
        Funcionario.query.filter((Funcionario.ativo == True) | (Funcionario.ativo.is_(None))),
        Funcionario,
        current_user,
    ).order_by(Funcionario.nome).all()
    sec_id_rel = request.args.get("secretaria_id", type=int) if security.has_global_scope(current_user) else current_user.secretaria_id
    assinatura_gestor = obter_assinatura_oficial_secretaria(sec_id_rel) if sec_id_rel else None
    return render_template('relatorio_pessoal.html', funcionarios=funcionarios, assinatura_gestor=assinatura_gestor)    

@app.route("/admin/escolas/atalhos")
@login_required
@security.require_permission("view_ponto")
def atalhos_escolas():
    escolas = security.scope_query(
        LocalTrabalho.query, LocalTrabalho, current_user
    ).order_by(LocalTrabalho.nome).all()
    return render_template("atalhos_escolas.html", escolas=escolas)

@app.route("/admin/unidades_ponto")
@login_required
@security.require_permission("view_ponto")
def unidades_ponto():
    locais = security.scope_query(
        LocalTrabalho.query, LocalTrabalho, current_user
    ).order_by(LocalTrabalho.nome).all()
    return render_template("unidades_ponto.html", locais=locais)


# ==============================================================================
# MÓDULO INDEPENDENTE DE ORGANOGRAMA & QUADRO DE CARGOS DA SECRETARIA
# ==============================================================================

@app.route('/organograma')
@login_required
@security.require_permission("view_organograma")
def organograma_page():
    exercicios_q = security.scope_query(
        OrganogramaExercicio.query, OrganogramaExercicio, current_user
    )
    exercicios = exercicios_q.order_by(OrganogramaExercicio.ano.desc(), OrganogramaExercicio.id.desc()).all()

    if not exercicios and security.has_permission(current_user, "manage_organograma"):
        ano_atual = datetime.now().year
        sec_id_novo = current_user.secretaria_id
        sec_nome = current_user.secretaria.nome if current_user.secretaria else "SECRETARIA"
        sec_sigla = (current_user.secretaria.sigla if (current_user.secretaria and current_user.secretaria.sigla) else "GABINETE")
        novo_ex = OrganogramaExercicio(
            ano=ano_atual,
            titulo=f"Quadro de Cargos — {sec_nome} ({ano_atual})",
            secretaria_id=sec_id_novo,
            ativo=True,
            criado_por_id=current_user.id if hasattr(current_user, 'id') else None
        )
        db.session.add(novo_ex)
        db.session.commit()

        no_raiz = OrganogramaNode(
            exercicio_id=novo_ex.id,
            parent_id=None,
            tipo="CARGO_CHEFIA",
            titulo="Secretário(a) Municipal",
            sigla=sec_sigla,
            nivel_hierarquico=1,
            tipo_vinculo_requerido="COMISSIONADO",
            vagas_totais=1
        )
        db.session.add(no_raiz)
        db.session.commit()
        exercicios = [novo_ex]

    exercicio_id = request.args.get('exercicio_id', type=int)
    selected_exercicio = None
    if exercicio_id:
        cand = db.session.get(OrganogramaExercicio, exercicio_id)
        if cand and security.can_access_record(current_user, cand):
            selected_exercicio = cand
    if not selected_exercicio and exercicios:
        selected_exercicio = exercicios[0]

    return render_template('organograma.html',
                           exercicios=exercicios,
                           selected_exercicio=selected_exercicio)


@app.route('/api/organograma/tree/<int:exercicio_id>')
@login_required
@security.require_permission("view_organograma", api=True)
def api_organograma_tree(exercicio_id):
    exercicio = OrganogramaExercicio.query.get_or_404(exercicio_id)
    if not security.can_access_record(current_user, exercicio):
        registrar_violacao_acesso(f"Organograma tree exercicio_id={exercicio_id}")
        return {"success": False, "message": "Acesso negado: organograma pertence a outra secretaria."}, 403
    nodes = OrganogramaNode.query.filter_by(exercicio_id=exercicio.id).all()
    valid_ids = {n.id for n in nodes}
    
    nodes_data = []
    total_cargos = 0
    total_vagas = 0
    total_ocupadas = 0
    total_vagas_vagas = 0
    custo_total_estimado = 0.0
    
    for n in nodes:
        total_cargos += 1
        total_vagas += (n.vagas_totais or 1)
        
        servidores_ativos = OrganogramaServidor.query.filter_by(node_id=n.id, ativo=True).all()
        qtd_ocupadas = len(servidores_ativos)
        total_ocupadas += qtd_ocupadas
        
        vagas_livres = max(0, (n.vagas_totais or 1) - qtd_ocupadas)
        total_vagas_vagas += vagas_livres
        
        servidores_list = []
        for s in servidores_ativos:
            remun = s.remuneracao_estimada or 0.0
            custo_total_estimado += remun
            servidores_list.append({
                "id": s.id,
                "nome": s.nome_servidor,
                "cpf": s.cpf or "---",
                "matricula": s.matricula_vinculo or "---",
                "tipo_vinculo": s.tipo_vinculo or "COMISSIONADO",
                "portaria_nomeacao": s.portaria_nomeacao or "---",
                "data_nomeacao": s.data_nomeacao.strftime('%d/%m/%Y') if s.data_nomeacao else "---",
                "data_inicio": s.data_inicio.strftime('%d/%m/%Y') if s.data_inicio else "---",
                "remuneracao": remun,
                "foto_url": s.foto_url or ""
            })
            
        status_vaga = "DESOCUPADO"
        if qtd_ocupadas > 0:
            if qtd_ocupadas >= (n.vagas_totais or 1):
                status_vaga = "PREENCHIDO"
            else:
                status_vaga = "PARCIAL"
                
        parent_id_str = str(n.parent_id) if (n.parent_id and n.parent_id in valid_ids) else ""

        nodes_data.append({
            "id": str(n.id),
            "parentId": parent_id_str,
            "title": n.titulo,
            "sigla": n.sigla or "",
            "tipo": n.tipo or "UNIDADE",
            "nivel": n.nivel_hierarquico or 1,
            "tipo_vinculo_requerido": n.tipo_vinculo_requerido or "QUALQUER",
            "vagas_totais": n.vagas_totais or 1,
            "vagas_ocupadas": qtd_ocupadas,
            "vagas_livres": vagas_livres,
            "status_vaga": status_vaga,
            "servidores": servidores_list
        })
        
    taxa_ocupacao = round((total_ocupadas / total_vagas * 100), 1) if total_vagas > 0 else 0
    kpis = {
        "total_cargos": total_cargos,
        "total_vagas": total_vagas,
        "total_ocupadas": total_ocupadas,
        "total_vagas_vagas": total_vagas_vagas,
        "taxa_ocupacao": taxa_ocupacao,
        "custo_total_estimado": custo_total_estimado
    }
    
    historico_db = OrganogramaHistorico.query.filter_by(exercicio_id=exercicio.id).order_by(OrganogramaHistorico.data_hora.desc()).limit(20).all()
    historico_list = [{
        "id": h.id,
        "tipo_evento": h.tipo_evento,
        "descricao": h.descricao,
        "portaria": h.portaria_referencia or "---",
        "usuario": h.usuario_nome or "Sistema",
        "data_hora": h.data_hora.strftime('%d/%m/%Y às %H:%M') if h.data_hora else "---"
    } for h in historico_db]
    
    return {
        "success": True,
        "exercicio": {"id": exercicio.id, "ano": exercicio.ano, "titulo": exercicio.titulo},
        "nodes": nodes_data,
        "kpis": kpis,
        "historico": historico_list
    }


@app.route('/api/organograma/exercicio/salvar', methods=['POST'])
@login_required
@security.require_permission("manage_organograma", api=True)
def api_organograma_exercicio_salvar():
    try:
        data = request.json or {}
        ano = int(data.get('ano', datetime.now().year))
        titulo = data.get('titulo', f'Quadro de Cargos - Exercício {ano}').strip()
        copiar_de_id = data.get('copiar_de_id')
        sec_id = (
            data.get('secretaria_id') or current_user.secretaria_id
            if security.has_global_scope(current_user)
            else current_user.secretaria_id
        )

        novo_ex = OrganogramaExercicio(
            ano=ano,
            titulo=titulo,
            secretaria_id=int(sec_id) if sec_id else None,
            ativo=True,
            criado_por_id=current_user.id
        )
        db.session.add(novo_ex)
        db.session.commit()

        if copiar_de_id:
            ex_antigo = db.session.get(OrganogramaExercicio, copiar_de_id)
            if ex_antigo and security.can_access_record(current_user, ex_antigo):
                id_map = {}
                old_nodes = OrganogramaNode.query.filter_by(exercicio_id=ex_antigo.id).all()
                for old_n in old_nodes:
                    new_n = OrganogramaNode(
                        exercicio_id=novo_ex.id,
                        tipo=old_n.tipo,
                        titulo=old_n.titulo,
                        sigla=old_n.sigla,
                        nivel_hierarquico=old_n.nivel_hierarquico,
                        tipo_vinculo_requerido=old_n.tipo_vinculo_requerido,
                        vagas_totais=old_n.vagas_totais,
                        ordem=old_n.ordem
                    )
                    db.session.add(new_n)
                    db.session.flush()
                    id_map[old_n.id] = new_n.id

                for old_n in old_nodes:
                    if old_n.parent_id and old_n.id in id_map and old_n.parent_id in id_map:
                        new_node_id = id_map[old_n.id]
                        new_node = db.session.get(OrganogramaNode, new_node_id)
                        new_node.parent_id = id_map[old_n.parent_id]
                db.session.commit()

        hist = OrganogramaHistorico(
            exercicio_id=novo_ex.id,
            tipo_evento="CRIACAO_EXERCICIO",
            descricao=f"Novo Exercício '{titulo}' criado por {current_user.username}.",
            usuario_id=current_user.id,
            usuario_nome=current_user.username
        )
        db.session.add(hist)
        db.session.commit()

        return {"success": True, "exercicio_id": novo_ex.id}
    except Exception as e:
        db.session.rollback()
        return {"success": False, "message": str(e)}, 500


@app.route('/api/organograma/exercicio/limpar', methods=['POST'])
@login_required
@security.require_permission("delete_permanently", api=True)
def api_organograma_exercicio_limpar():
    try:
        data = request.json or {}
        exercicio_id = data.get('exercicio_id')
        if not exercicio_id:
            return {"success": False, "message": "ID do exercício é obrigatório."}, 400

        ex_obj = db.session.get(OrganogramaExercicio, exercicio_id)
        if not ex_obj or not security.can_access_record(current_user, ex_obj):
            registrar_violacao_acesso(f"Limpar organograma exercicio_id={exercicio_id}")
            return {"success": False, "message": "Acesso negado: organograma pertence a outra secretaria."}, 403

        OrganogramaHistorico.query.filter_by(exercicio_id=exercicio_id).delete(synchronize_session=False)

        OrganogramaServidor.query.filter(OrganogramaServidor.node_id.in_(
            db.session.query(OrganogramaNode.id).filter_by(exercicio_id=exercicio_id)
        )).delete(synchronize_session=False)

        OrganogramaNode.query.filter_by(exercicio_id=exercicio_id).delete(synchronize_session=False)
        db.session.commit()

        sec_sigla = (ex_obj.secretaria.sigla if (ex_obj.secretaria and ex_obj.secretaria.sigla) else "GABINETE")
        no_raiz = OrganogramaNode(
            exercicio_id=exercicio_id,
            parent_id=None,
            tipo="CARGO_CHEFIA",
            titulo="Secretário(a) Municipal",
            sigla=sec_sigla,
            nivel_hierarquico=1,
            tipo_vinculo_requerido="COMISSIONADO",
            vagas_totais=1
        )
        db.session.add(no_raiz)
        db.session.commit()

        hist = OrganogramaHistorico(
            exercicio_id=exercicio_id,
            node_id=no_raiz.id,
            tipo_evento="EDICAO_NO",
            descricao="Estrutura do exercício limpa pelo usuário. Nó raiz inicial criado.",
            usuario_id=current_user.id if hasattr(current_user, 'id') else None,
            usuario_nome=current_user.username if hasattr(current_user, 'username') else "Sistema"
        )
        db.session.add(hist)
        db.session.commit()

        return {"success": True}
    except Exception as e:
        db.session.rollback()
        return {"success": False, "message": str(e)}, 500


@app.route('/api/organograma/node/salvar', methods=['POST'])
@login_required
@security.require_permission("manage_organograma", api=True)
def api_organograma_node_salvar():
    try:
        data = request.json or {}
        node_id = data.get('id')
        exercicio_id = data.get('exercicio_id')
        parent_id = data.get('parent_id')
        if parent_id and str(parent_id).strip() != "" and str(parent_id) != "null":
            parent_id = int(parent_id)
        else:
            parent_id = None

        if node_id:
            node_chk = db.session.get(OrganogramaNode, node_id)
            if not node_chk or not security.can_access_record(current_user, node_chk):
                registrar_violacao_acesso(f"Salvar organograma node_id={node_id}")
                return {"success": False, "message": "Acesso negado."}, 403
        elif exercicio_id:
            ex_chk = db.session.get(OrganogramaExercicio, exercicio_id)
            if not ex_chk or not security.can_access_record(current_user, ex_chk):
                registrar_violacao_acesso(f"Adicionar node em exercicio_id={exercicio_id}")
                return {"success": False, "message": "Acesso negado."}, 403
            
        titulo = data.get('titulo', '').strip()
        sigla = data.get('sigla', '').strip()
        tipo = data.get('tipo', 'UNIDADE')
        tipo_vinculo = data.get('tipo_vinculo_requerido', 'QUALQUER')
        vagas_totais = int(data.get('vagas_totais', 1) or 1)
        
        if not titulo:
            return {"success": False, "message": "O título do cargo ou unidade é obrigatório."}, 400
            
        nivel_hierarquico = 1
        if parent_id:
            parent_node = OrganogramaNode.query.get(parent_id)
            if parent_node:
                nivel_hierarquico = (parent_node.nivel_hierarquico or 1) + 1

        if node_id:
            node = OrganogramaNode.query.get_or_404(node_id)
            node.titulo = titulo
            node.sigla = sigla
            node.tipo = tipo
            node.parent_id = parent_id
            node.nivel_hierarquico = nivel_hierarquico
            node.tipo_vinculo_requerido = tipo_vinculo
            node.vagas_totais = vagas_totais
            desc = f"Cargo/Unidade '{titulo}' atualizado."
            evento = "EDICAO_NO"
        else:
            node = OrganogramaNode(
                exercicio_id=exercicio_id,
                parent_id=parent_id,
                titulo=titulo,
                sigla=sigla,
                tipo=tipo,
                nivel_hierarquico=nivel_hierarquico,
                tipo_vinculo_requerido=tipo_vinculo,
                vagas_totais=vagas_totais
            )
            db.session.add(node)
            desc = f"Novo Cargo/Unidade '{titulo}' adicionado à estrutura."
            evento = "ADICAO_NO"
            
        db.session.commit()
        
        hist = OrganogramaHistorico(
            exercicio_id=node.exercicio_id,
            node_id=node.id,
            tipo_evento=evento,
            descricao=desc,
            usuario_id=current_user.id if hasattr(current_user, 'id') else None,
            usuario_nome=current_user.username if hasattr(current_user, 'username') else "Sistema"
        )
        db.session.add(hist)
        db.session.commit()
        
        return {"success": True}
    except Exception as e:
        db.session.rollback()
        return {"success": False, "message": str(e)}, 500


@app.route('/api/organograma/node/deletar', methods=['POST'])
@login_required
@security.require_permission("delete_permanently", api=True)
def api_organograma_node_deletar():
    try:
        data = request.json or {}
        node_id = data.get('node_id')
        node = OrganogramaNode.query.get_or_404(node_id)
        if not security.can_access_record(current_user, node):
            registrar_violacao_acesso(f"Deletar organograma node_id={node_id}")
            return {"success": False, "message": "Acesso negado."}, 403
        
        filhos = OrganogramaNode.query.filter_by(parent_id=node.id).count()
        if filhos > 0:
            return {"success": False, "message": "Não é possível excluir um item que possui sub-unidades vinculadas. Remova os subordinados primeiro."}, 400
            
        titulo_removido = node.titulo
        exercicio_id = node.exercicio_id
        
        OrganogramaHistorico.query.filter_by(node_id=node.id).update({"node_id": None})
        db.session.delete(node)
        db.session.commit()
        
        hist = OrganogramaHistorico(
            exercicio_id=exercicio_id,
            tipo_evento="REMOCAO_NO",
            descricao=f"Cargo/Unidade '{titulo_removido}' removido do organograma.",
            usuario_id=current_user.id if hasattr(current_user, 'id') else None,
            usuario_nome=current_user.username if hasattr(current_user, 'username') else "Sistema"
        )
        db.session.add(hist)
        db.session.commit()
        
        return {"success": True}
    except Exception as e:
        db.session.rollback()
        return {"success": False, "message": str(e)}, 500


@app.route('/api/organograma/servidor/nomear', methods=['POST'])
@login_required
@security.require_permission("manage_organograma", api=True)
def api_organograma_servidor_nomear():
    try:
        data = request.json or {}
        node_id = data.get('node_id')
        nome_servidor = data.get('nome_servidor', '').strip()
        cpf = data.get('cpf', '').strip()
        matricula_vinculo = data.get('matricula_vinculo', '').strip()
        tipo_vinculo = data.get('tipo_vinculo', 'COMISSIONADO')
        portaria_nomeacao = data.get('portaria_nomeacao', '').strip() or "S/N"
        data_nomeacao_str = data.get('data_nomeacao')
        data_inicio_str = data.get('data_inicio')
        remuneracao_estimada = float(data.get('remuneracao_estimada', 0.0) or 0.0)
        foto_url = data.get('foto_url', '').strip()

        if not node_id or not nome_servidor:
            return {"success": False, "message": "Nome do servidor e cargo são obrigatórios."}, 400

        node = OrganogramaNode.query.get_or_404(node_id)
        if not security.can_access_record(current_user, node):
            registrar_violacao_acesso(f"Nomear em organograma node_id={node_id}")
            return {"success": False, "message": "Acesso negado."}, 403
        
        dt_nom = None
        if data_nomeacao_str and str(data_nomeacao_str).strip():
            try:
                dt_nom = datetime.strptime(data_nomeacao_str, '%Y-%m-%d').date()
            except ValueError:
                dt_nom = datetime.now().date()
        else:
            dt_nom = datetime.now().date()

        dt_ini = None
        if data_inicio_str and str(data_inicio_str).strip():
            try:
                dt_ini = datetime.strptime(data_inicio_str, '%Y-%m-%d').date()
            except ValueError:
                dt_ini = dt_nom
        else:
            dt_ini = dt_nom
        
        servidor = OrganogramaServidor(
            node_id=node.id,
            nome_servidor=nome_servidor,
            cpf=cpf,
            matricula_vinculo=matricula_vinculo,
            tipo_vinculo=tipo_vinculo,
            portaria_nomeacao=portaria_nomeacao,
            data_nomeacao=dt_nom,
            data_inicio=dt_ini,
            remuneracao_estimada=remuneracao_estimada,
            foto_url=foto_url,
            ativo=True
        )
        db.session.add(servidor)
        db.session.commit()
        
        desc = f"Servidor(a) {nome_servidor} NOMEADO(A) para o cargo de '{node.titulo}' (Portaria/Ato nº {portaria_nomeacao})."
        hist = OrganogramaHistorico(
            exercicio_id=node.exercicio_id,
            node_id=node.id,
            servidor_id=servidor.id,
            tipo_evento="NOMEACAO",
            descricao=desc,
            portaria_referencia=portaria_nomeacao,
            usuario_id=current_user.id if hasattr(current_user, 'id') else None,
            usuario_nome=current_user.username if hasattr(current_user, 'username') else "Sistema"
        )
        db.session.add(hist)
        db.session.commit()
        
        return {"success": True}
    except Exception as e:
        db.session.rollback()
        return {"success": False, "message": str(e)}, 500


@app.route('/api/organograma/servidor/exonerar', methods=['POST'])
@login_required
@security.require_permission("manage_organograma", api=True)
def api_organograma_servidor_exonerar():
    try:
        data = request.json or {}
        servidor_id = data.get('servidor_id')
        portaria_exoneracao = data.get('portaria_exoneracao', '').strip()
        data_exoneracao_str = data.get('data_exoneracao')
        motivo_exoneracao = data.get('motivo_exoneracao', 'Exoneração a Pedido / Ofício').strip()

        if not servidor_id:
            return {"success": False, "message": "ID do servidor é obrigatório."}, 400

        if not portaria_exoneracao:
            return {"success": False, "message": "A Portaria de Exoneração é OBRIGATÓRIA para desligar/exonerar um servidor do quadro."}, 400

        servidor = OrganogramaServidor.query.get_or_404(servidor_id)
        node = db.session.get(OrganogramaNode, servidor.node_id)
        if not node or not security.can_access_record(current_user, node):
            registrar_violacao_acesso(f"Exonerar organograma servidor_id={servidor_id}")
            return {"success": False, "message": "Acesso negado."}, 403
        
        dt_exo = datetime.strptime(data_exoneracao_str, '%Y-%m-%d').date() if data_exoneracao_str else datetime.now().date()
        
        servidor.ativo = False
        servidor.portaria_exoneracao = portaria_exoneracao
        servidor.data_exoneracao = dt_exo
        servidor.motivo_exoneracao = motivo_exoneracao
        db.session.commit()
        
        desc = f"Servidor(a) {servidor.nome_servidor} EXONERADO(A) do cargo de '{node.titulo if node else '---'}' mediante a Portaria de Exoneração nº {portaria_exoneracao}. Motivo: {motivo_exoneracao}."
        hist = OrganogramaHistorico(
            exercicio_id=node.exercicio_id if node else 1,
            node_id=node.id if node else None,
            servidor_id=servidor.id,
            tipo_evento="EXONERACAO",
            descricao=desc,
            portaria_referencia=portaria_exoneracao,
            usuario_id=current_user.id,
            usuario_nome=current_user.username
        )
        db.session.add(hist)
        db.session.commit()
        
        return {"success": True}
    except Exception as e:
        db.session.rollback()
        return {"success": False, "message": str(e)}, 500


@app.route('/api/organograma/servidor/substituir', methods=['POST'])
@login_required
@security.require_permission("manage_organograma", api=True)
def api_organograma_servidor_substituir():
    try:
        data = request.json or {}
        servidor_antigo_id = data.get('servidor_antigo_id')
        portaria_exoneracao = data.get('portaria_exoneracao', '').strip()
        data_exoneracao_str = data.get('data_exoneracao')
        motivo_exoneracao = data.get('motivo_exoneracao', 'Substituição no Cargo').strip()

        nome_novo_servidor = data.get('nome_novo_servidor', '').strip()
        cpf_novo = data.get('cpf_novo', '').strip()
        matricula_novo = data.get('matricula_novo', '').strip()
        tipo_vinculo_novo = data.get('tipo_vinculo_novo', 'COMISSIONADO')
        portaria_nomeacao = data.get('portaria_nomeacao', '').strip()
        data_nomeacao_str = data.get('data_nomeacao')
        remuneracao_estimada = float(data.get('remuneracao_estimada', 0.0) or 0.0)
        foto_url_novo = data.get('foto_url_novo', '').strip()

        if not servidor_antigo_id or not nome_novo_servidor:
            return {"success": False, "message": "Preencha os dados do servidor antigo e do novo servidor."}, 400

        if not portaria_exoneracao:
            return {"success": False, "message": "A Portaria de Exoneração do antigo ocupante é OBRIGATÓRIA."}, 400

        if not portaria_nomeacao:
            return {"success": False, "message": "A Portaria de Nomeação do novo servidor é OBRIGATÓRIA."}, 400

        servidor_antigo = OrganogramaServidor.query.get_or_404(servidor_antigo_id)
        node = OrganogramaNode.query.get_or_404(servidor_antigo.node_id)
        if not security.can_access_record(current_user, node):
            registrar_violacao_acesso(f"Substituir organograma servidor_id={servidor_antigo_id}")
            return {"success": False, "message": "Acesso negado."}, 403
        dt_exo = datetime.strptime(data_exoneracao_str, '%Y-%m-%d').date() if data_exoneracao_str else datetime.now().date()
        
        servidor_antigo.ativo = False
        servidor_antigo.portaria_exoneracao = portaria_exoneracao
        servidor_antigo.data_exoneracao = dt_exo
        servidor_antigo.motivo_exoneracao = motivo_exoneracao
        
        dt_nom = datetime.strptime(data_nomeacao_str, '%Y-%m-%d').date() if data_nomeacao_str else datetime.now().date()
        
        novo_servidor = OrganogramaServidor(
            node_id=node.id,
            nome_servidor=nome_novo_servidor,
            cpf=cpf_novo,
            matricula_vinculo=matricula_novo,
            tipo_vinculo=tipo_vinculo_novo,
            portaria_nomeacao=portaria_nomeacao,
            data_nomeacao=dt_nom,
            data_inicio=dt_nom,
            remuneracao_estimada=remuneracao_estimada,
            foto_url=foto_url_novo,
            ativo=True
        )
        db.session.add(novo_servidor)
        db.session.commit()
        
        desc = f"SUBSTITUIÇÃO DE CARGO em '{node.titulo}': Servidor(a) {servidor_antigo.nome_servidor} EXONERADO(A) (Portaria nº {portaria_exoneracao}) e Servidor(a) {nome_novo_servidor} NOMEADO(A) (Portaria nº {portaria_nomeacao})."
        hist = OrganogramaHistorico(
            exercicio_id=node.exercicio_id,
            node_id=node.id,
            servidor_id=novo_servidor.id,
            tipo_evento="SUBSTITUICAO",
            descricao=desc,
            portaria_referencia=f"Exo: {portaria_exoneracao} / Nom: {portaria_nomeacao}",
            usuario_id=current_user.id,
            usuario_nome=current_user.username
        )
        db.session.add(hist)
        db.session.commit()
        
        return {"success": True}
    except Exception as e:
        db.session.rollback()
        return {"success": False, "message": str(e)}, 500


@app.route('/organograma/exportar/excel/<int:exercicio_id>')
@login_required
@security.require_permission("view_organograma")
def organograma_exportar_excel(exercicio_id):
    exercicio = OrganogramaExercicio.query.get_or_404(exercicio_id)
    if not security.can_access_record(current_user, exercicio):
        registrar_violacao_acesso(f"Exportar organograma exercicio_id={exercicio_id}")
        return "Acesso negado", 403
    nodes = OrganogramaNode.query.filter_by(exercicio_id=exercicio.id).all()
    
    output = io.StringIO()
    writer = csv.writer(output, delimiter=';')
    
    writer.writerow(['EXERCÍCIO', 'SIGLA', 'UNIDADE / CARGO', 'TIPO', 'TIPO VÍNCULO REQUERIDO', 'VAGAS PREVISTAS', 'SERVIDORES NOMEADOS', 'PORTARIA NOMEAÇÃO', 'DATA NOMEAÇÃO', 'STATUS'])
    
    for n in nodes:
        servidores_ativos = OrganogramaServidor.query.filter_by(node_id=n.id, ativo=True).all()
        if servidores_ativos:
            for s in servidores_ativos:
                writer.writerow([
                    exercicio.ano,
                    n.sigla or '',
                    n.titulo,
                    n.tipo,
                    n.tipo_vinculo_requerido,
                    n.vagas_totais,
                    s.nome_servidor,
                    s.portaria_nomeacao or '',
                    s.data_nomeacao.strftime('%d/%m/%Y') if s.data_nomeacao else '',
                    'OCUPADO'
                ])
        else:
            writer.writerow([
                exercicio.ano,
                n.sigla or '',
                n.titulo,
                n.tipo,
                n.tipo_vinculo_requerido,
                n.vagas_totais,
                'VAGO / DESOCUPADO',
                '---',
                '---',
                'VAGO'
            ])
            
    output.seek(0)
    filename = f"quadro_cargos_organograma_{exercicio.ano}.csv"
    return Response(
        output.getvalue().encode('utf-8-sig'),
        mimetype="text/csv",
        headers={"Content-disposition": f"attachment; filename={filename}"}
    )


@app.route('/api/organograma/buscar_funcionarios')
@login_required
@security.require_permission("view_organograma", api=True)
def api_organograma_buscar_funcionarios():
    q = request.args.get('q', '').strip()
    query = security.scope_query(Funcionario.query, Funcionario, current_user)
    if q:
        query = query.filter(
            db.or_(
                Funcionario.nome.ilike(f"%{q}%"),
                Funcionario.cpf.ilike(f"%{q}%"),
                Funcionario.num_vinculo.ilike(f"%{q}%")
            )
        )
    funcionarios = query.limit(20).all()
    results = []
    for f in funcionarios:
        results.append({
            "id": f.id,
            "nome": f.nome,
            "cpf": f.cpf or "",
            "matricula": f.num_vinculo or "",
            "tipo_vinculo": f.tipo_vinculo or "COMISSIONADO",
            "remuneracao": str(f.remuneracao or "0.00"),
            "foto_url": f.foto_path or ""
        })
    return {"success": True, "funcionarios": results}


@app.route('/organograma/pdf/<int:exercicio_id>')
@login_required
@security.require_permission("view_organograma")
def organograma_pdf_view(exercicio_id):
    exercicio = OrganogramaExercicio.query.get_or_404(exercicio_id)
    if not security.can_access_record(current_user, exercicio):
        registrar_violacao_acesso(f"PDF organograma exercicio_id={exercicio_id}")
        return "Acesso negado", 403
    nodes = OrganogramaNode.query.filter_by(exercicio_id=exercicio.id).order_by(OrganogramaNode.nivel_hierarquico, OrganogramaNode.ordem, OrganogramaNode.id).all()
    valid_ids = {n.id for n in nodes}
    
    nodes_by_id = {}
    nodes_quadro = []
    servidores_list = []
    
    total_cargos = 0
    total_vagas = 0
    total_ocupadas = 0
    total_vagas_vagas = 0
    custo_total_estimado = 0.0

    for n in nodes:
        total_cargos += 1
        v_tot = n.vagas_totais or 1
        total_vagas += v_tot
        
        servidores_ativos = OrganogramaServidor.query.filter_by(node_id=n.id, ativo=True).all()
        qtd_ocupadas = len(servidores_ativos)
        total_ocupadas += qtd_ocupadas
        vagas_livres = max(0, v_tot - qtd_ocupadas)
        total_vagas_vagas += vagas_livres
        
        servidor_nome = servidores_ativos[0].nome_servidor if servidores_ativos else "VAGA"
        is_vaga = len(servidores_ativos) == 0
        parent_id = n.parent_id if (n.parent_id and n.parent_id in valid_ids) else None
        
        for s in servidores_ativos:
            remun = s.remuneracao_estimada or 0.0
            custo_total_estimado += remun
            servidores_list.append({
                "id": s.id,
                "nome": s.nome_servidor,
                "cpf": s.cpf or "---",
                "cargo_titulo": n.titulo,
                "tipo_vinculo": s.tipo_vinculo or "COMISSIONADO",
                "portaria_nomeacao": s.portaria_nomeacao or "---",
                "data_nomeacao": s.data_nomeacao.strftime('%d/%m/%Y') if s.data_nomeacao else "---",
                "remuneracao": remun
            })
            
        nodes_quadro.append({
            "sigla": n.sigla or "---",
            "titulo": n.titulo,
            "tipo": n.tipo or "UNIDADE",
            "tipo_vinculo_requerido": n.tipo_vinculo_requerido or "QUALQUER",
            "vagas_totais": v_tot,
            "vagas_ocupadas": qtd_ocupadas,
            "vagas_livres": vagas_livres,
            "status": "PREENCHIDO" if vagas_livres == 0 else "VAGO"
        })
        
        nodes_by_id[n.id] = {
            "id": n.id,
            "parent_id": parent_id,
            "titulo": n.titulo,
            "sigla": n.sigla or "",
            "nivel": n.nivel_hierarquico or 1,
            "tipo": n.tipo,
            "servidor_nome": servidor_nome,
            "is_vaga": is_vaga,
            "children": []
        }

    root_nodes = []
    for node_id, node_data in nodes_by_id.items():
        p_id = node_data["parent_id"]
        if p_id and p_id in nodes_by_id:
            nodes_by_id[p_id]["children"].append(node_data)
        else:
            root_nodes.append(node_data)

    taxa_ocupacao = round((total_ocupadas / total_vagas * 100), 1) if total_vagas > 0 else 0
    kpis = {
        "total_cargos": total_cargos,
        "total_vagas": total_vagas,
        "total_ocupadas": total_ocupadas,
        "total_vagas_vagas": total_vagas_vagas,
        "taxa_ocupacao": taxa_ocupacao,
        "custo_total_estimado": custo_total_estimado
    }
    
    historico_db = OrganogramaHistorico.query.filter_by(exercicio_id=exercicio.id).order_by(OrganogramaHistorico.data_hora.desc()).limit(30).all()
    historico_list = [{
        "data_hora": h.data_hora.strftime('%d/%m/%Y às %H:%M') if h.data_hora else "---",
        "tipo_evento": h.tipo_evento,
        "descricao": h.descricao,
        "portaria": h.portaria_referencia or "---",
        "usuario": h.usuario_nome or "Sistema"
    } for h in historico_db]

    data_hoje = datetime.now().strftime('%d/%m/%Y às %H:%M')
    return render_template(
        'organograma_pdf.html',
        exercicio=exercicio,
        root_nodes=root_nodes,
        nodes_quadro=nodes_quadro,
        servidores_list=servidores_list,
        historico_list=historico_list,
        kpis=kpis,
        data_hoje=data_hoje,
        datetime=datetime
    )


# =========================================================================
# MÓDULO: PORTAL DO SERVIDOR - ATESTADOS MÉDICOS & JUSTIFICATIVAS DE FALTAS
# =========================================================================

def extrair_dados_ocr_atestado(file_bytes, filename):
    resultado = {"crm": None, "cid": None, "dias": None}
    if not file_bytes:
        return resultado

    texto_extraido = ""
    ext = (filename or "").split(".")[-1].lower()

    if ext == "pdf":
        try:
            with pdfplumber.open(io.BytesIO(file_bytes)) as pdf:
                for page in pdf.pages:
                    txt = page.extract_text()
                    if txt:
                        texto_extraido += txt + "\n"
        except Exception as e:
            print("Erro ao ler PDF no OCR:", e)

    if texto_extraido:
        # Busca CRM: CRM/PI 12345, CRM 12345, CRM-PI 12345
        match_crm = re.search(r'(?:CRM|crm)[\s/:\.\-]*([A-Z]{2})?[\s/:\.\-]*(\d{3,7})', texto_extraido)
        if match_crm:
            uf = match_crm.group(1) or ""
            num = match_crm.group(2)
            resultado["crm"] = f"CRM{'/' + uf.upper() if uf else ''} {num}"

        # Busca CID: Z00, Z00.0, J11, B34.9
        match_cid = re.search(r'\b([A-Z]\d{2}(?:\.\d{1,2})?)\b', texto_extraido)
        if match_cid:
            resultado["cid"] = match_cid.group(1)

        # Busca Dias: 15 dias, 3 (três) dias
        match_dias = re.search(r'(\d+)\s*(?:dias|dia)', texto_extraido, re.IGNORECASE)
        if match_dias:
            try:
                resultado["dias"] = int(match_dias.group(1))
            except Exception:
                pass

    return resultado


@app.route("/portal/servidor/login", methods=["GET", "POST"])
def portal_servidor_login():
    if session.get("servidor_id"):
        return redirect(url_for("portal_servidor_dashboard"))

    if request.method == "POST":
        ip_key = f"portal_srv:{request.remote_addr}"
        limited, retry_after = security.login_rate_limiter.is_limited(ip_key, max_attempts=15, window_seconds=300)
        if limited:
            flash(f"Muitas tentativas de acesso. Aguarde {retry_after} segundos.", "danger")
            return redirect(url_for("portal_servidor_login"))

        cpf_raw = request.form.get("cpf", "").strip()
        data_nasc_raw = request.form.get("data_nasc", "").strip()

        cpf_clean = re.sub(r"\D", "", cpf_raw)
        if not cpf_clean:
            flash("Informe um CPF válido para login.", "danger")
            return redirect(url_for("portal_servidor_login"))

        # Busca indexada por cpf_limpo (sem carregar todos os registros na memória!)
        funcionario = Funcionario.query.filter(
            (Funcionario.cpf_limpo == cpf_clean) | (Funcionario.cpf == cpf_raw)
        ).order_by(Funcionario.ativo.desc(), Funcionario.id.desc()).first()

        if not funcionario:
            security.login_rate_limiter.register_failure(ip_key)
            flash("CPF não encontrado no cadastro do município. Procure o RH da Secretaria.", "danger")
            return redirect(url_for("portal_servidor_login"))

        if not funcionario.data_nasc:
            flash("Data de nascimento não cadastrada para este servidor. Contate o RH.", "danger")
            return redirect(url_for("portal_servidor_login"))

        dt_nasc_valida = False
        data_nasc_clean = re.sub(r"\D", "", data_nasc_raw)

        dt_func_str1 = funcionario.data_nasc.strftime("%d/%m/%Y")
        dt_func_str2 = funcionario.data_nasc.strftime("%Y-%m-%d")
        dt_func_clean = funcionario.data_nasc.strftime("%d%m%Y")

        if data_nasc_raw in (dt_func_str1, dt_func_str2) or data_nasc_clean == dt_func_clean:
            dt_nasc_valida = True

        if not dt_nasc_valida:
            security.login_rate_limiter.register_failure(ip_key)
            flash("Data de nascimento (senha) incorreta. Tente no formato DD/MM/AAAA.", "danger")
            return redirect(url_for("portal_servidor_login"))

        security.login_rate_limiter.reset(ip_key)
        session["servidor_id"] = funcionario.id
        session["servidor_nome"] = funcionario.nome
        session["servidor_cpf"] = funcionario.cpf
        flash(f"Bem-vindo(a), {funcionario.nome}!", "success")
        return redirect(url_for("portal_servidor_dashboard"))

    return render_template("portal_servidor_login.html")


@app.route("/portal/servidor/dashboard")
def portal_servidor_dashboard():
    servidor_id = session.get("servidor_id")
    if not servidor_id:
        return redirect(url_for("portal_servidor_login"))

    funcionario = Funcionario.query.get(servidor_id)
    if not funcionario:
        session.pop("servidor_id", None)
        return redirect(url_for("portal_servidor_login"))

    justificativas = JustificativaFalta.query.filter_by(funcionario_id=funcionario.id).order_by(JustificativaFalta.data_solicitacao.desc()).all()
    return render_template("portal_servidor_dashboard.html", funcionario=funcionario, justificativas=justificativas)


@app.route("/portal/servidor/justificativa/nova")
def portal_servidor_justificativa_nova():
    if not session.get("servidor_id"):
        return redirect(url_for("portal_servidor_login"))
    return render_template("portal_servidor_justificativa.html")


@app.route("/portal/servidor/justificativa/salvar", methods=["POST"])
def portal_servidor_justificativa_salvar():
    servidor_id = session.get("servidor_id")
    if not servidor_id:
        return redirect(url_for("portal_servidor_login"))

    funcionario = Funcionario.query.get(servidor_id)
    if not funcionario:
        return redirect(url_for("portal_servidor_login"))

    motivo = request.form.get("motivo_ausencia", "").strip()
    dt_inicio_str = request.form.get("data_inicio_afastamento", "").strip()
    dias_str = request.form.get("dias_solicitados", "1").strip()

    if not motivo:
        flash("O motivo da ausência é obrigatório.", "danger")
        return redirect(url_for("portal_servidor_justificativa_nova"))

    dt_inicio = None
    if dt_inicio_str:
        try:
            dt_inicio = datetime.strptime(dt_inicio_str, "%Y-%m-%d").date()
        except ValueError:
            pass

    try:
        dias_req = int(dias_str)
    except ValueError:
        dias_req = 1

    file = request.files.get("anexo")
    anexo_b64 = None
    ext = None
    ocr_res = {"crm": None, "cid": None, "dias": None}

    if file and file.filename:
        file_bytes = file.read()
        if file_bytes:
            anexo_b64 = base64.b64encode(file_bytes).decode("utf-8")
            ext = file.filename.split(".")[-1].lower() if "." in file.filename else "jpg"
            ocr_res = extrair_dados_ocr_atestado(file_bytes, file.filename)

    # Gera Protocolo Único
    ano_atual = datetime.now().year
    protocolo = f"JUST-{ano_atual}-{str(uuid.uuid4().hex[:6]).upper()}"

    just = JustificativaFalta(
        protocolo=protocolo,
        funcionario_id=funcionario.id,
        secretaria_id=funcionario.secretaria_id,
        motivo_ausencia=motivo,
        data_inicio_afastamento=dt_inicio,
        dias_solicitados=dias_req,
        anexo_base64=anexo_b64,
        extensao_anexo=ext,
        crm_medico_ocr=ocr_res.get("crm"),
        cid_ocr=ocr_res.get("cid"),
        dias_atestado_ocr=ocr_res.get("dias"),
        status="PENDENTE"
    )

    db.session.add(just)
    db.session.commit()

    flash(f"Justificativa enviada com sucesso! Seu número de protocolo é {protocolo}.", "success")
    return redirect(url_for("portal_servidor_dashboard"))


@app.route("/portal/servidor/atestado/download/<int:id>")
def portal_servidor_download_atestado(id):
    just = JustificativaFalta.query.get_or_404(id)

    is_owner = session.get("servidor_id") == just.funcionario_id
    is_rh = (
        current_user.is_authenticated
        and security.has_permission(current_user, "view_atestados")
        and security.can_access_record(current_user, just)
    )

    if not (is_owner or is_rh):
        if current_user.is_authenticated:
            registrar_violacao_acesso(f"Download atestado_id={id}")
            return "Acesso negado", 403
        flash("Acesso não autorizado.", "danger")
        return redirect(url_for("portal_servidor_login"))

    if not just.anexo_base64:
        flash("Anexo não disponível.", "danger")
        return redirect(url_for("portal_servidor_dashboard"))

    try:
        file_data = base64.b64decode(just.anexo_base64)
        mimetype = "application/pdf" if just.extensao_anexo == "pdf" else f"image/{just.extensao_anexo or 'jpeg'}"
        return Response(file_data, mimetype=mimetype)
    except Exception as e:
        print("Erro ao decodificar anexo base64:", e)
        flash("Erro ao abrir anexo.", "danger")
        return redirect(url_for("portal_servidor_dashboard"))


@app.route("/portal/servidor/logout")
def portal_servidor_logout():
    session.pop("servidor_id", None)
    session.pop("servidor_nome", None)
    session.pop("servidor_cpf", None)
    flash("Sessão encerrada com sucesso.", "success")
    return redirect(url_for("portal_servidor_login"))


# === ROTAS DE ADMIN/RH PARA GESTÃO DE ATESTADOS ===

@app.route("/admin/atestados")
@login_required
@security.require_permission("view_atestados")
def admin_atestados():
    status_filter = request.args.get("status", "TODOS").upper()
    search = request.args.get("search", "").strip()

    query = security.scope_query(JustificativaFalta.query, JustificativaFalta, current_user)
    if security.get_role_scope(current_user) == "unidade":
        query = query.join(Funcionario).filter(Funcionario.local_trabalho_id == current_user.local_trabalho_id)

    if status_filter in ("PENDENTE", "APROVADO", "REJEITADO"):
        query = query.filter(JustificativaFalta.status == status_filter)

    if search:
        search_like = f"%{search}%"
        if security.get_role_scope(current_user) != "unidade":
            query = query.join(Funcionario)
        query = query.filter(
            (Funcionario.nome.ilike(search_like)) |
            (Funcionario.cpf.ilike(search_like)) |
            (JustificativaFalta.protocolo.ilike(search_like))
        )

    justificativas = query.order_by(JustificativaFalta.data_solicitacao.desc()).all()

    base_query = security.scope_query(JustificativaFalta.query, JustificativaFalta, current_user)
    if security.get_role_scope(current_user) == "unidade":
        base_query = base_query.join(Funcionario).filter(Funcionario.local_trabalho_id == current_user.local_trabalho_id)

    total_qtd = base_query.count()
    pendentes_qtd = base_query.filter(JustificativaFalta.status == "PENDENTE").count()
    aprovados_qtd = base_query.filter(JustificativaFalta.status == "APROVADO").count()
    rejeitados_qtd = base_query.filter(JustificativaFalta.status == "REJEITADO").count()

    return render_template(
        "admin_atestados.html",
        justificativas=justificativas,
        total_qtd=total_qtd,
        pendentes_qtd=pendentes_qtd,
        aprovados_qtd=aprovados_qtd,
        rejeitados_qtd=rejeitados_qtd,
        current_status=status_filter,
        search_query=search
    )


@app.route("/api/atestados/aprovar", methods=["POST"])
@login_required
@security.require_permission("decide_atestados", api=True)
def api_atestados_aprovar():
    data = request.get_json() or {}
    just_id = data.get("id")
    dias_liberados = data.get("dias_liberados", 1)
    obs = data.get("observacao", "").strip()

    if not just_id:
        return jsonify({"success": False, "message": "ID do atestado não fornecido."})

    just = db.session.get(JustificativaFalta, just_id)
    if not just:
        return jsonify({"success": False, "message": "Solicitação não encontrada."})
    if not security.can_access_record(current_user, just):
        registrar_violacao_acesso(f"Aprovar atestado_id={just_id}")
        return jsonify({"success": False, "message": "Acesso negado: atestado pertence a outra secretaria."}), 403

    try:
        dias_val = int(dias_liberados)
    except ValueError:
        dias_val = just.dias_solicitados

    just.status = "APROVADO"
    just.dias_liberados_municipio = dias_val
    just.observacao_rh = obs
    just.analisado_por_id = current_user.id
    just.data_analise = datetime.utcnow()

    log = LogAuditoria(
        usuario_id=current_user.id,
        secretaria_id=just.secretaria_id,
        nivel="INFO",
        acao=f"Aprovou Atestado {just.protocolo}"[:250],
        alvo=f"Servidor: {just.funcionario.nome} | Dias: {dias_val}"[:495]
    )
    db.session.add(log)
    db.session.commit()

    try:
        notificar_servidor_pwa(
            funcionario_id=just.funcionario_id,
            titulo="Justificativa Aprovada",
            mensagem=f"Seu protocolo {just.protocolo} foi aprovado pelo RH ({dias_val} dia(s) abonado(s)).",
            tipo="PONTO_JUSTIFICATIVA",
            url_destino="/app-servidor/ponto",
            criado_por_id=current_user.id,
        )
    except Exception:
        pass

    return jsonify({"success": True, "message": "Solicitação Aprovada com Sucesso!"})


@app.route("/api/atestados/reprovar", methods=["POST"])
@login_required
@security.require_permission("decide_atestados", api=True)
def api_atestados_reprovar():
    data = request.get_json() or {}
    just_id = data.get("id")
    motivo = data.get("motivo_rejeicao", "").strip()

    if not just_id:
        return jsonify({"success": False, "message": "ID do atestado não fornecido."})

    if not motivo:
        return jsonify({"success": False, "message": "O motivo do indeferimento é OBRIGATÓRIO!"})

    just = db.session.get(JustificativaFalta, just_id)
    if not just:
        return jsonify({"success": False, "message": "Solicitação não encontrada."})
    if not security.can_access_record(current_user, just):
        registrar_violacao_acesso(f"Reprovar atestado_id={just_id}")
        return jsonify({"success": False, "message": "Acesso negado: atestado pertence a outra secretaria."}), 403

    just.status = "REJEITADO"
    just.motivo_rejeicao = motivo
    just.analisado_por_id = current_user.id
    just.data_analise = datetime.utcnow()

    log = LogAuditoria(
        usuario_id=current_user.id,
        secretaria_id=just.secretaria_id,
        nivel="INFO",
        acao=f"Indeferiu Atestado {just.protocolo}"[:250],
        alvo=f"Servidor: {just.funcionario.nome} | Motivo: {motivo}"[:495]
    )
    db.session.add(log)
    db.session.commit()

    try:
        notificar_servidor_pwa(
            funcionario_id=just.funcionario_id,
            titulo="Justificativa Indeferida pelo RH",
            mensagem=f"Protocolo {just.protocolo}: {motivo[:140]}",
            tipo="PONTO_JUSTIFICATIVA",
            url_destino="/app-servidor/ponto",
            criado_por_id=current_user.id,
        )
    except Exception:
        pass

    return jsonify({"success": True, "message": "Solicitação Indeferida com Sucesso!"})


@app.route("/admin/atestados/pdf/<int:id>")
def atestado_parecer_pdf(id):
    just = JustificativaFalta.query.get_or_404(id)

    servidor_id = session.get("servidor_id")
    is_owner = servidor_id == just.funcionario_id
    is_rh = (
        current_user.is_authenticated
        and security.has_permission(current_user, "view_atestados")
        and security.can_access_record(current_user, just)
    )
    if not (is_owner or is_rh):
        if current_user.is_authenticated:
            registrar_violacao_acesso(f"PDF parecer atestado_id={id}")
            return "Acesso negado", 403
        flash("Acesso não autorizado.", "danger")
        return redirect(url_for("portal_servidor_login"))

    data_emissao = datetime.now().strftime("%d/%m/%Y às %H:%M")

    return render_template(
        "atestado_parecer_pdf.html",
        j=just,
        data_emissao=data_emissao,
        assinatura_gestor=obter_assinatura_oficial_secretaria(just.funcionario.secretaria_id if just.funcionario else None),
    )


# ==========================================
def obter_servidores_pendentes(funcionarios, locais):
    """
    Retorna os IDs e a lista estruturada com o diagnóstico dos servidores que possuem pendências eleitorais:
    - Zona Eleitoral em branco
    - Zona Eleitoral diferente da Zona 18 ('018' ou '18')
    - Seção Eleitoral em branco
    - Seção e Zona que não coincidem com nenhum Colégio Eleitoral cadastrado no sistema
    """
    mapeados_ids = set()

    for loc in locais:
        sec_norm_set = loc.get_secoes_normalized()
        loc_zona_norm = normalizar_numero_eleitoral(loc.zona_eleitoral)

        for f in funcionarios:
            f_zona_norm = normalizar_numero_eleitoral(f.zona_eleitoral)
            f_sec_norm = normalizar_numero_eleitoral(f.secao_eleitoral)

            zona_matches = (not f_zona_norm or f_zona_norm in ["18", "018", loc_zona_norm])
            if zona_matches and f_sec_norm and f_sec_norm in sec_norm_set:
                mapeados_ids.add(f.id)

    pendentes_dados = []
    pendentes_ids = set()

    for f in funcionarios:
        f_zona_norm = normalizar_numero_eleitoral(f.zona_eleitoral)
        f_sec_norm = normalizar_numero_eleitoral(f.secao_eleitoral)

        sem_zona = not f_zona_norm
        fora_zona18 = bool(f_zona_norm and f_zona_norm not in ["18", "018"])
        sem_secao = not f_sec_norm
        nao_mapeado = f.id not in mapeados_ids

        if sem_zona or fora_zona18 or sem_secao or nao_mapeado:
            pendentes_ids.add(f.id)
            motivos = []

            if sem_zona:
                motivos.append("Zona em branco")
            elif fora_zona18:
                motivos.append(f"Zona {f.zona_eleitoral} (Fora da Zona 18)")

            if sem_secao:
                motivos.append("Seção em branco")
            elif nao_mapeado:
                motivos.append("Seção/Zona diferente do cadastro dos colégios")

            pendentes_dados.append({
                "funcionario": f,
                "motivo": " | ".join(motivos) if motivos else "Pendência Cadastral"
            })

    return pendentes_ids, pendentes_dados


@app.route("/eleitoral", methods=["GET"])
@login_required
@security.require_permission("view_eleitoral")
def eleitoral_index():
    sec_id = request.args.get("secretaria_id", type=int)
    busca = request.args.get("busca", "").strip()

    secretarias = Secretaria.query.order_by(Secretaria.nome).all()
    locais = LocalVotacao.query.order_by(LocalVotacao.nome).all()

    query_func = Funcionario.query.filter_by(ativo=True)
    if sec_id:
        query_func = query_func.filter_by(secretaria_id=sec_id)
    
    funcionarios = query_func.all()

    locais_dados = []
    mapeados_ids = set()

    for loc in locais:
        if busca and busca.lower() not in loc.nome.lower() and busca.lower() not in (loc.bairro or "").lower() and busca not in loc.secoes:
            continue

        sec_norm_set = loc.get_secoes_normalized()
        loc_zona_norm = normalizar_numero_eleitoral(loc.zona_eleitoral)

        funcs_no_local = []
        for f in funcionarios:
            f_zona_norm = normalizar_numero_eleitoral(f.zona_eleitoral)
            f_sec_norm = normalizar_numero_eleitoral(f.secao_eleitoral)

            zona_matches = (not f_zona_norm or f_zona_norm in ["18", "018", loc_zona_norm])
            if zona_matches and f_sec_norm and f_sec_norm in sec_norm_set:
                funcs_no_local.append(f)
                mapeados_ids.add(f.id)

        por_secretaria = {}
        for f in funcs_no_local:
            sec_nome = f.secretaria.nome if f.secretaria else "Sem Secretaria"
            por_secretaria[sec_nome] = por_secretaria.get(sec_nome, 0) + 1

        locais_dados.append({
            "local": loc,
            "total_servidores": len(funcs_no_local),
            "por_secretaria": por_secretaria,
            "secoes_lista": loc.get_secoes_list()
        })

    total_servidores = len(funcionarios)
    total_com_titulo = sum(1 for f in funcionarios if f.titulo_eleitor or f.secao_eleitoral)
    total_mapeados = len(mapeados_ids)
    
    # Pendências eleitorais calculadas via função unificada
    pendentes_ids, _ = obter_servidores_pendentes(funcionarios, locais)
    total_pendentes = len(pendentes_ids)

    top_locais = sorted(locais_dados, key=lambda x: x["total_servidores"], reverse=True)[:5]

    return render_template(
        "locais_votacao.html",
        locais_dados=locais_dados,
        secretarias=secretarias,
        sec_id_selecionado=sec_id,
        busca=busca,
        stats={
            "total_servidores": total_servidores,
            "total_com_titulo": total_com_titulo,
            "total_mapeados": total_mapeados,
            "total_pendentes": total_pendentes,
            "total_locais": len(locais),
            "top_locais": top_locais
        }
    )


@app.route("/eleitoral/local/novo", methods=["POST"])
@login_required
@security.require_permission("manage_eleitoral")
def eleitoral_local_novo():
    nome = request.form.get("nome", "").strip()
    zona_eleitoral = request.form.get("zona_eleitoral", "018").strip()
    secoes = request.form.get("secoes", "").strip()
    bairro = request.form.get("bairro", "").strip()
    endereco = request.form.get("endereco", "").strip()
    observacoes = request.form.get("observacoes", "").strip()
    tipo_zona = (request.form.get("tipo_zona") or "URBANA").strip().upper()
    meta_cobertura = request.form.get("meta_cobertura", type=int) or 0
    lat_raw = (request.form.get("latitude") or "").strip().replace(",", ".")
    lng_raw = (request.form.get("longitude") or "").strip().replace(",", ".")
    lat_val = float(lat_raw) if lat_raw else None
    lng_val = float(lng_raw) if lng_raw else None

    if not nome or not secoes:
        flash("Nome do Colégio e Seções são obrigatórios!", "danger")
        return redirect(url_for("eleitoral_index"))

    novo_local = LocalVotacao(
        nome=nome,
        zona_eleitoral=zona_eleitoral,
        secoes=secoes,
        bairro=bairro,
        endereco=endereco,
        observacoes=observacoes,
        tipo_zona=tipo_zona if tipo_zona in ("URBANA", "RURAL") else "URBANA",
        meta_cobertura=max(0, meta_cobertura),
        latitude=lat_val,
        longitude=lng_val,
    )
    db.session.add(novo_local)

    log = LogAuditoria(
        usuario_id=current_user.id,
        acao="Cadastrou Local de Votação"[:50],
        alvo=f"Local: {nome} | Z: {zona_eleitoral} | Seções: {secoes}"[:250]
    )
    db.session.add(log)
    db.session.commit()

    flash(f"Local de Votação '{nome}' cadastrado com sucesso!", "success")
    return redirect(url_for("eleitoral_index"))


@app.route("/eleitoral/local/<int:id>/editar", methods=["POST"])
@login_required
@security.require_permission("manage_eleitoral")
def eleitoral_local_editar(id):
    local = LocalVotacao.query.get_or_404(id)

    local.nome = request.form.get("nome", local.nome).strip()
    local.zona_eleitoral = request.form.get("zona_eleitoral", local.zona_eleitoral).strip()
    local.secoes = request.form.get("secoes", local.secoes).strip()
    local.bairro = request.form.get("bairro", local.bairro).strip()
    local.endereco = request.form.get("endereco", local.endereco).strip()
    local.observacoes = request.form.get("observacoes", local.observacoes).strip()
    if request.form.get("tipo_zona"):
        tz = request.form.get("tipo_zona").strip().upper()
        if tz in ("URBANA", "RURAL"):
            local.tipo_zona = tz
    if request.form.get("meta_cobertura") is not None and request.form.get("meta_cobertura") != "":
        local.meta_cobertura = max(0, request.form.get("meta_cobertura", type=int) or 0)
    if request.form.get("latitude") is not None:
        lr = request.form.get("latitude", "").strip().replace(",", ".")
        local.latitude = float(lr) if lr else None
    if request.form.get("longitude") is not None:
        lgr = request.form.get("longitude", "").strip().replace(",", ".")
        local.longitude = float(lgr) if lgr else None

    log = LogAuditoria(
        usuario_id=current_user.id,
        acao=f"Editou Local Votação ID {id}"[:50],
        alvo=f"Local: {local.nome} | Seções: {local.secoes}"[:250]
    )
    db.session.add(log)
    db.session.commit()

    flash(f"Local de Votação '{local.nome}' atualizado!", "success")
    return redirect(url_for("eleitoral_index"))


@app.route("/eleitoral/local/<int:id>/excluir", methods=["POST"])
@login_required
@security.require_permission("delete_permanently")
def eleitoral_local_excluir(id):
    local = LocalVotacao.query.get_or_404(id)
    nome = local.nome

    db.session.delete(local)
    log = LogAuditoria(
        usuario_id=current_user.id,
        acao=f"Excluiu Local Votação ID {id}"[:50],
        alvo=f"Local Excluído: {nome}"[:250]
    )
    db.session.add(log)
    db.session.commit()

    flash(f"Local de Votação '{nome}' excluído com sucesso.", "warning")
    return redirect(url_for("eleitoral_index"))


@app.route("/api/eleitoral/local/<int:id>/servidores", methods=["GET"])
@login_required
@security.require_permission("view_eleitoral", api=True)
def api_eleitoral_servidores_local(id):
    local = LocalVotacao.query.get_or_404(id)
    sec_id = request.args.get("secretaria_id", type=int)

    sec_norm_set = local.get_secoes_normalized()
    loc_zona_norm = normalizar_numero_eleitoral(local.zona_eleitoral)

    query = Funcionario.query.filter_by(ativo=True)
    if sec_id:
        query = query.filter_by(secretaria_id=sec_id)

    funcionarios = query.all()
    resultado = []

    for f in funcionarios:
        f_zona_norm = normalizar_numero_eleitoral(f.zona_eleitoral)
        f_sec_norm = normalizar_numero_eleitoral(f.secao_eleitoral)

        zona_matches = (not f_zona_norm or f_zona_norm in ["18", "018", loc_zona_norm])
        if zona_matches and f_sec_norm and f_sec_norm in sec_norm_set:
            resultado.append({
                "id": f.id,
                "nome": f.nome,
                "cpf": f.cpf or "---",
                "funcao": f.funcao.nome if f.funcao else "---",
                "secretaria": f.secretaria.nome if f.secretaria else "---",
                "local_trabalho": f.local_trabalho.nome if f.local_trabalho else "---",
                "zona": f.zona_eleitoral or local.zona_eleitoral,
                "secao": f.secao_eleitoral or "---",
                "telefone": f.telefone or "---"
            })

    resultado.sort(key=lambda x: x["nome"])

    return jsonify({
        "success": True,
        "local": {
            "id": local.id,
            "nome": local.nome,
            "zona": local.zona_eleitoral,
            "secoes": local.secoes,
            "bairro": local.bairro or "---",
            "endereco": local.endereco or "---"
        },
        "total": len(resultado),
        "servidores": resultado
    })


@app.route("/api/eleitoral/servidores-pendentes", methods=["GET"])
@login_required
@security.require_permission("view_eleitoral", api=True)
def api_eleitoral_servidores_pendentes():
    sec_id = request.args.get("secretaria_id", type=int)

    locais = LocalVotacao.query.all()
    query = Funcionario.query.filter_by(ativo=True)
    if sec_id:
        query = query.filter_by(secretaria_id=sec_id)
    
    funcionarios = query.all()
    _, pendentes_dados = obter_servidores_pendentes(funcionarios, locais)

    resultado = []
    for item in pendentes_dados:
        f = item["funcionario"]
        resultado.append({
            "id": f.id,
            "nome": f.nome,
            "cpf": f.cpf or "---",
            "funcao": f.funcao.nome if f.funcao else "---",
            "secretaria": f.secretaria.nome if f.secretaria else "---",
            "local_trabalho": f.local_trabalho.nome if f.local_trabalho else "---",
            "zona": f.zona_eleitoral or "---",
            "secao": f.secao_eleitoral or "---",
            "telefone": f.telefone or "---",
            "motivo": item["motivo"]
        })

    resultado.sort(key=lambda x: x["nome"])

    return jsonify({
        "success": True,
        "total": len(resultado),
        "servidores": resultado
    })


@app.route("/eleitoral/pdf", methods=["GET"])
@login_required
@security.require_permission("view_eleitoral")
def eleitoral_pdf():
    tipo = request.args.get("tipo", "sintetico")
    sec_id = request.args.get("secretaria_id", type=int)
    local_id = request.args.get("local_id", type=int)
    secao_filtro = request.args.get("secao", "").strip()
    pendentes_flag = request.args.get("pendentes", type=int) or (1 if tipo == "pendentes" else 0)

    sec_selecionada = Secretaria.query.get(sec_id) if sec_id else None
    local_selecionado = LocalVotacao.query.get(local_id) if local_id else None

    query_func = Funcionario.query.filter_by(ativo=True)
    if sec_id:
        query_func = query_func.filter_by(secretaria_id=sec_id)
    funcionarios = query_func.all()

    locais_all = LocalVotacao.query.order_by(LocalVotacao.nome).all()

    if pendentes_flag:
        _, pendentes_dados = obter_servidores_pendentes(funcionarios, locais_all)
        servidores_pendentes = [item["funcionario"] for item in pendentes_dados]
        servidores_pendentes.sort(key=lambda x: (x.secretaria.nome if x.secretaria else "", x.nome))
        data_emissao = datetime.now().strftime("%d/%m/%Y às %H:%M")

        return render_template(
            "locais_votacao_pdf.html",
            tipo="pendentes",
            servidores_pendentes=servidores_pendentes,
            sec_selecionada=sec_selecionada,
            total_geral_eleitores=len(servidores_pendentes),
            data_emissao=data_emissao
        )

    if local_id:
        locais = LocalVotacao.query.filter_by(id=local_id).all()
    else:
        locais = locais_all

    secao_norm_filtro = normalizar_numero_eleitoral(secao_filtro) if secao_filtro else None

    relatorio_dados = []
    total_geral_eleitores = 0

    for loc in locais:
        sec_norm_set = loc.get_secoes_normalized()
        loc_zona_norm = normalizar_numero_eleitoral(loc.zona_eleitoral)

        funcs_no_local = []
        for f in funcionarios:
            f_zona_norm = normalizar_numero_eleitoral(f.zona_eleitoral)
            f_sec_norm = normalizar_numero_eleitoral(f.secao_eleitoral)

            zona_matches = (not f_zona_norm or f_zona_norm == loc_zona_norm)
            if zona_matches and f_sec_norm and f_sec_norm in sec_norm_set:
                if secao_norm_filtro and f_sec_norm != secao_norm_filtro:
                    continue
                funcs_no_local.append(f)

        if not funcs_no_local and secao_norm_filtro:
            continue

        funcs_no_local.sort(key=lambda x: (x.secao_eleitoral or "", x.nome))

        por_secretaria = {}
        for f in funcs_no_local:
            snome = f.secretaria.nome if f.secretaria else "Sem Secretaria"
            por_secretaria[snome] = por_secretaria.get(snome, 0) + 1

        total_geral_eleitores += len(funcs_no_local)

        relatorio_dados.append({
            "local": loc,
            "total_servidores": len(funcs_no_local),
            "por_secretaria": por_secretaria,
            "servidores": funcs_no_local
        })

    data_emissao = datetime.now().strftime("%d/%m/%Y às %H:%M")

    return render_template(
        "locais_votacao_pdf.html",
        tipo=tipo,
        locais_dados=relatorio_dados,
        sec_selecionada=sec_selecionada,
        local_selecionado=local_selecionado,
        secao_filtro=secao_filtro,
        total_geral_eleitores=total_geral_eleitores,
        data_emissao=data_emissao
    )


# ==============================================================================
# MÓDULO EXECUTIVO: PAINEL SUPREMO DO PREFEITO (GOVERNANÇA MUNICIPAL 360°)
# ==============================================================================

def _prefeito_models_ctx():
    return {
        "Secretaria": Secretaria,
        "Funcionario": Funcionario,
        "RescisaoHistorico": RescisaoHistorico,
        "ContratoGerado": ContratoGerado,
        "LogAuditoria": LogAuditoria,
        "BackupHistorico": BackupHistorico,
        "Padrinho": Padrinho,
        "LocalTrabalho": LocalTrabalho,
        "HistoricoLotacao": HistoricoLotacao,
        "RegistroPonto": RegistroPonto,
        "JustificativaFalta": JustificativaFalta,
        "LocalVotacao": LocalVotacao,
        "DocumentoServidor": DocumentoServidor,
        "HistoricoVinculoExercicio": HistoricoVinculoExercicio,
        "normalizar_numero_eleitoral": normalizar_numero_eleitoral,
    }


@app.route("/prefeito", methods=["GET"])
@login_required
@security.require_permission("view_prefeito_panel")
def painel_prefeito():
    is_global = security.has_global_scope(current_user)
    sec_id = request.args.get("secretaria_id", type=int) if is_global else current_user.secretaria_id
    escopo = (request.args.get("escopo") or "comissionados_contratados").strip()
    if escopo not in ("comissionados_contratados", "todos", "comissionado", "contratado", "efetivo", "terceirizado"):
        escopo = "comissionados_contratados"
    padrinho_id = request.args.get("padrinho_id", type=int)
    validacao = (request.args.get("validacao") or "").strip()
    busca = (request.args.get("busca") or "").strip()

    dados = prefeito_service.build_prefeito_dashboard_data(
        models=_prefeito_models_ctx(),
        filtro_secretaria_id=sec_id,
        filtro_escopo=escopo,
        filtro_padrinho_id=padrinho_id,
        filtro_validacao=validacao,
        filtro_busca=busca,
    )
    return render_template("prefeito_dashboard.html", dados=dados)


@app.route("/api/prefeito/servidor/<int:func_id>", methods=["GET"])
@login_required
@security.require_permission("view_prefeito_panel", api=True)
def api_prefeito_servidor_360(func_id):
    f_chk = db.session.get(Funcionario, func_id)
    if not f_chk or not security.can_access_record(current_user, f_chk):
        return jsonify({"success": False, "message": "Acesso negado ou servidor não encontrado."}), 403
    dossie = prefeito_service.get_dossie_servidor_360(_prefeito_models_ctx(), func_id)
    if not dossie:
        return jsonify({"success": False, "message": "Servidor não encontrado."}), 404
    return jsonify({"success": True, "dossie": dossie})


@app.route("/api/prefeito/atualizar_teto", methods=["POST"])
@login_required
@security.require_permission("view_prefeito_panel", api=True)
def api_prefeito_atualizar_teto():
    data = request.get_json(silent=True) or request.form
    sec_id = data.get("secretaria_id")
    try:
        sec_id = int(sec_id)
    except (TypeError, ValueError):
        return jsonify({"success": False, "message": "Secretaria inválida."}), 400

    if not security.has_global_scope(current_user) and int(sec_id) != int(current_user.secretaria_id or -1):
        return jsonify({"success": False, "message": "Acesso negado: você só pode alterar tetos da sua própria secretaria."}), 403

    sec = db.session.get(Secretaria, sec_id)
    if not sec:
        return jsonify({"success": False, "message": "Secretaria não encontrada."}), 404

    try:
        teto_com = max(0, int(data.get("teto_comissionados") or 0))
    except (TypeError, ValueError):
        teto_com = 0
    teto_folha = max(0.0, float(security.parse_remuneracao_float(data.get("teto_folha_mensal"))))

    sec.teto_comissionados = teto_com
    sec.teto_folha_mensal = teto_folha
    db.session.commit()

    registrar_log(
        "DEFINIU TETO SECRETARIA",
        f"{sec.nome}: Vagas={teto_com} | Folha=R$ {teto_folha:,.2f}",
        nivel="INFO",
        secretaria_id=sec.id,
    )
    return jsonify({
        "success": True,
        "message": f"Tetos de '{sec.nome}' atualizados com sucesso!",
        "teto_comissionados": teto_com,
        "teto_folha_mensal": teto_folha,
    })


@app.route("/prefeito/exportar_excel", methods=["GET"])
@login_required
@security.require_permission("view_prefeito_panel")
def prefeito_exportar_excel():
    is_global = security.has_global_scope(current_user)
    sec_id = request.args.get("secretaria_id", type=int) if is_global else current_user.secretaria_id
    escopo = (request.args.get("escopo") or "comissionados_contratados").strip()
    padrinho_id = request.args.get("padrinho_id", type=int)
    validacao = (request.args.get("validacao") or "").strip()
    busca = (request.args.get("busca") or "").strip()

    dados = prefeito_service.build_prefeito_dashboard_data(
        models=_prefeito_models_ctx(),
        filtro_secretaria_id=sec_id,
        filtro_escopo=escopo,
        filtro_padrinho_id=padrinho_id,
        filtro_validacao=validacao,
        filtro_busca=busca,
    )
    xlsx_bytes = prefeito_service.export_prefeito_excel_bytes(dados)
    registrar_log(
        "EXPORTOU RELATORIO PREFEITO",
        f"Excel Executivo (escopo={escopo}, registros={dados['kpis']['filtrado_qtd']})",
        nivel="SECURITY",
    )
    stamp = datetime.now().strftime("%Y%m%d_%H%M")
    return Response(
        xlsx_bytes,
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={
            "Content-Disposition": f"attachment;filename=painel_prefeito_{stamp}.xlsx"
        },
    )


@app.route("/prefeito/relatorio_executivo", methods=["GET"])
@login_required
@security.require_permission("view_prefeito_panel")
def prefeito_relatorio_executivo():
    is_global = security.has_global_scope(current_user)
    sec_id = request.args.get("secretaria_id", type=int) if is_global else current_user.secretaria_id
    escopo = (request.args.get("escopo") or "comissionados_contratados").strip()
    padrinho_id = request.args.get("padrinho_id", type=int)
    validacao = (request.args.get("validacao") or "").strip()
    busca = (request.args.get("busca") or "").strip()

    dados = prefeito_service.build_prefeito_dashboard_data(
        models=_prefeito_models_ctx(),
        filtro_secretaria_id=sec_id,
        filtro_escopo=escopo,
        filtro_padrinho_id=padrinho_id,
        filtro_validacao=validacao,
        filtro_busca=busca,
    )
    registrar_log(
        "IMPRIMIU RELATORIO PREFEITO",
        f"Relatório Executivo A4 (escopo={escopo}, registros={dados['kpis']['filtrado_qtd']})",
        nivel="SECURITY",
    )
    return render_template(
        "prefeito_relatorio_pdf.html",
        dados=dados,
        emitido_por=current_user.nome_completo or current_user.username,
        emitido_ip=request.remote_addr or "N/D",
        assinatura_gestor=obter_assinatura_oficial_secretaria(sec_id) if sec_id else None,
    )


# ==============================================================================
# MÓDULO FASE 4: FICHA PROFISSIONAL A4, DOSSIÊ DIGITAL (GED) & VIRADA 2027
# ==============================================================================

@app.route("/ficha/profissional/<int:func_id>", methods=["GET"])
@login_required
@security.require_permission("view_rh")
def ficha_profissional_a4(func_id):
    f = db.session.get(Funcionario, func_id)
    if not f or not security.can_access_record(current_user, f):
        registrar_violacao_acesso(f"Ficha Profissional A4 funcionario_id={func_id}")
        flash("Acesso negado: servidor não encontrado ou pertence a outra secretaria.", "error")
        return redirect(url_for("sistema"))

    docs = (
        DocumentoServidor.query.filter_by(funcionario_id=f.id)
        .order_by(DocumentoServidor.data_upload.desc())
        .all()
    )
    ged_checklist = ficha_service.get_ged_checklist(docs)
    exercicios = (
        HistoricoVinculoExercicio.query.filter_by(funcionario_id=f.id)
        .order_by(HistoricoVinculoExercicio.ano_exercicio.desc())
        .all()
    )
    pct_comp, faltantes = prefeito_service.calc_completude_servidor(f)
    rep = obter_dados_representante_secretaria(f.secretaria)
    fuso_br = pytz.timezone("America/Sao_Paulo")
    emitido_em = datetime.now(fuso_br).strftime("%d/%m/%Y às %H:%M")

    # URL pública de validação para o QR Code
    validar_url = url_for("validar_documento", codigo=f.token_validacao, _external=True)

    lotacoes_prof_f = (
        ProfessorLotacaoPedagogica.query.filter_by(funcionario_id=f.id, ativo=True)
        .order_by(ProfessorLotacaoPedagogica.principal.desc(), ProfessorLotacaoPedagogica.ano_escolar.asc())
        .all()
    )
    lotacao_pedagogica = educacao_indicadores_service.agrupar_lotacoes_professor(lotacoes_prof_f) if lotacoes_prof_f else None

    return render_template(
        "ficha_profissional_a4.html",
        f=f,
        rep=rep,
        assinatura_gestor=obter_assinatura_oficial_secretaria(f.secretaria_id),
        lotacao_pedagogica=lotacao_pedagogica,
        ged_checklist=ged_checklist,
        documentos=docs,
        exercicios=exercicios,
        completude_pct=pct_comp,
        pendencias=faltantes,
        emitido_em=emitido_em,
        emitido_por=current_user.nome_completo or current_user.username,
        validar_url=validar_url,
    )


@app.route("/api/ged/servidor/<int:func_id>", methods=["GET"])
@login_required
@security.require_permission("view_ged", api=True)
def api_ged_listar(func_id):
    f = db.session.get(Funcionario, func_id)
    if not f or not security.can_access_record(current_user, f):
        registrar_violacao_acesso(f"Listar GED funcionario_id={func_id}")
        return jsonify({"success": False, "message": "Acesso negado."}), 403

    docs = (
        DocumentoServidor.query.filter_by(funcionario_id=f.id)
        .order_by(DocumentoServidor.data_upload.desc())
        .all()
    )
    checklist = ficha_service.get_ged_checklist(docs)
    fuso_br = pytz.timezone("America/Sao_Paulo")
    docs_json = [
        {
            "id": d.id,
            "tipo_documento": d.tipo_documento,
            "tipo_label": ficha_service.GED_LABELS.get(d.tipo_documento, d.tipo_documento),
            "nome_arquivo": d.nome_arquivo,
            "mime_type": d.mime_type,
            "tamanho_fmt": _formatar_tamanho(d.tamanho_bytes),
            "observacao": d.observacao or "",
            "validado": bool(d.validado),
            "validado_por": d.validado_por.username if d.validado_por else "",
            "enviado_por": d.enviado_por.username if d.enviado_por else "Sistema",
            "data_upload_fmt": pytz.utc.localize(d.data_upload).astimezone(fuso_br).strftime("%d/%m/%Y %H:%M") if d.data_upload else "---",
            "view_url": url_for("ged_baixar_documento", doc_id=d.id),
            "download_url": url_for("ged_baixar_documento", doc_id=d.id, download=1),
        }
        for d in docs
    ]
    return jsonify({
        "success": True,
        "servidor": {"id": f.id, "nome": f.nome, "cpf": f.cpf or "---"},
        "checklist": checklist,
        "documentos": docs_json,
        "pode_gerenciar": security.has_permission(current_user, "manage_ged"),
        "pode_validar": security.has_permission(current_user, "validate_ged"),
        "pode_excluir": security.has_permission(current_user, "delete_permanently"),
    })


@app.route("/api/ged/upload/<int:func_id>", methods=["POST"])
@login_required
@security.require_permission("manage_ged", api=True)
def api_ged_upload(func_id):
    f = db.session.get(Funcionario, func_id)
    if not f or not security.can_access_record(current_user, f):
        registrar_violacao_acesso(f"Upload GED funcionario_id={func_id}")
        return jsonify({"success": False, "message": "Acesso negado."}), 403

    tipo = request.form.get("tipo_documento") or ""
    observacao = (request.form.get("observacao") or "").strip()[:250]
    arquivo = request.files.get("arquivo")

    ok, meta, err = ficha_service.preparar_upload_ged(arquivo, tipo)
    if not ok:
        return jsonify({"success": False, "message": err}), 400

    novo_doc = DocumentoServidor(
        funcionario_id=f.id,
        secretaria_id=f.secretaria_id,
        tipo_documento=meta["tipo_documento"],
        nome_arquivo=meta["nome_arquivo"],
        mime_type=meta["mime_type"],
        tamanho_bytes=meta["tamanho_bytes"],
        sha256=meta["sha256"],
        conteudo_b64=meta["conteudo_b64"],
        observacao=observacao or None,
        validado=False,
        enviado_por_id=current_user.id,
        data_upload=datetime.utcnow(),
    )
    db.session.add(novo_doc)
    db.session.commit()

    registrar_log(
        "ANEXOU DOCUMENTO GED",
        f"{f.nome} — {meta['tipo_documento']} ({meta['nome_arquivo']})",
        secretaria_id=f.secretaria_id,
    )
    return jsonify({"success": True, "message": "Documento anexado ao dossiê com sucesso!", "id": novo_doc.id})


@app.route("/ged/documento/<int:doc_id>", methods=["GET"])
@login_required
@security.require_permission("view_ged")
def ged_baixar_documento(doc_id):
    doc = db.session.get(DocumentoServidor, doc_id)
    if not doc or not security.can_access_record(current_user, doc):
        registrar_violacao_acesso(f"Download GED doc_id={doc_id}")
        flash("Acesso negado ao documento solicitado.", "error")
        return redirect(url_for("sistema"))

    raw = base64.b64decode(doc.conteudo_b64)
    as_att = request.args.get("download") == "1"
    return send_file(
        io.BytesIO(raw),
        mimetype=doc.mime_type,
        as_attachment=as_att,
        download_name=doc.nome_arquivo,
    )


@app.route("/api/ged/validar/<int:doc_id>", methods=["POST"])
@login_required
@security.require_permission("validate_ged", api=True)
def api_ged_validar(doc_id):
    doc = db.session.get(DocumentoServidor, doc_id)
    if not doc or not security.can_access_record(current_user, doc):
        registrar_violacao_acesso(f"Validar GED doc_id={doc_id}")
        return jsonify({"success": False, "message": "Acesso negado."}), 403

    doc.validado = not bool(doc.validado)
    doc.validado_por_id = current_user.id if doc.validado else None
    doc.validado_em = datetime.utcnow() if doc.validado else None
    db.session.commit()

    registrar_log(
        "VALIDOU DOCUMENTO GED" if doc.validado else "REVOGOU DOCUMENTO GED",
        f"Doc #{doc.id} ({doc.tipo_documento}) — {doc.funcionario.nome if doc.funcionario else ''}",
        secretaria_id=doc.secretaria_id,
    )
    return jsonify({"success": True, "validado": doc.validado})


@app.route("/api/ged/excluir/<int:doc_id>", methods=["POST"])
@login_required
@security.require_permission("delete_permanently", api=True)
def api_ged_excluir(doc_id):
    doc = db.session.get(DocumentoServidor, doc_id)
    if not doc or not security.can_access_record(current_user, doc):
        registrar_violacao_acesso(f"Excluir GED doc_id={doc_id}")
        return jsonify({"success": False, "message": "Acesso negado."}), 403

    alvo_txt = f"Doc #{doc.id} ({doc.tipo_documento} — {doc.nome_arquivo}) de {doc.funcionario.nome if doc.funcionario else ''}"
    sec_doc = doc.secretaria_id
    db.session.delete(doc)
    db.session.commit()

    registrar_log("EXCLUIU DOCUMENTO GED", alvo_txt, nivel="WARN", secretaria_id=sec_doc)
    return jsonify({"success": True, "message": "Documento removido do dossiê."})


@app.route("/admin/virada_exercicio", methods=["GET"])
@login_required
@security.require_permission("manage_virada_exercicio")
def virada_exercicio_painel():
    is_global = security.has_global_scope(current_user)
    ano_destino_default = max(2027, datetime.now().year + (1 if datetime.now().month >= 9 else 0))

    sec_filtro = request.args.get("secretaria_id", type=int) if is_global else current_user.secretaria_id
    vinculo_filtro = (request.args.get("tipo_vinculo") or "").strip()
    ano_filtro = request.args.get("ano_atual", type=int)
    busca = (request.args.get("busca") or "").strip()

    q = security.scope_query(
        Funcionario.query.filter((Funcionario.ativo == True) | (Funcionario.ativo.is_(None))),
        Funcionario,
        current_user,
    )
    if is_global and sec_filtro:
        q = q.filter(Funcionario.secretaria_id == sec_filtro)
    if vinculo_filtro:
        q = q.filter(Funcionario.tipo_vinculo == vinculo_filtro)
    if ano_filtro:
        q = q.filter(
            (Funcionario.ano_exercicio_atual == ano_filtro)
            | (Funcionario.ano_exercicio_atual.is_(None) if ano_filtro == 2026 else False)
        )
    if busca:
        like_b = f"%{busca}%"
        q = q.filter((Funcionario.nome.ilike(like_b)) | (Funcionario.cpf.ilike(like_b)))

    servidores = q.order_by(Funcionario.nome).all()
    secretarias = (
        Secretaria.query.order_by(Secretaria.nome).all()
        if is_global
        else Secretaria.query.filter_by(id=current_user.secretaria_id).all()
    )

    # Histórico resumido de viradas já registradas
    hist_q = security.scope_query(HistoricoVinculoExercicio.query, HistoricoVinculoExercicio, current_user)
    resumo_exercicios = (
        hist_q.with_entities(
            HistoricoVinculoExercicio.ano_exercicio,
            HistoricoVinculoExercicio.status,
            func.count(HistoricoVinculoExercicio.id),
        )
        .group_by(HistoricoVinculoExercicio.ano_exercicio, HistoricoVinculoExercicio.status)
        .order_by(HistoricoVinculoExercicio.ano_exercicio.desc())
        .all()
    )

    return render_template(
        "virada_exercicio.html",
        servidores=servidores,
        secretarias=secretarias,
        resumo_exercicios=resumo_exercicios,
        ano_destino_default=ano_destino_default,
        filtros={
            "secretaria_id": sec_filtro,
            "tipo_vinculo": vinculo_filtro,
            "ano_atual": ano_filtro,
            "busca": busca,
        },
    )


@app.route("/admin/virada_exercicio/executar", methods=["POST"])
@login_required
@security.require_permission("manage_virada_exercicio")
def executar_virada_exercicio_rota():
    func_ids = request.form.getlist("func_ids")
    ano_destino = request.form.get("ano_destino", type=int) or 2027
    nova_dt_inicio = parse_date(request.form.get("nova_dt_inicio"))
    nova_dt_termino = parse_date(request.form.get("nova_dt_termino"))
    tipo_reajuste = (request.form.get("tipo_reajuste") or "nenhum").strip()
    valor_reajuste = security.parse_remuneracao_float(request.form.get("valor_reajuste"))
    numero_portaria = (request.form.get("numero_portaria") or "").strip().upper()
    data_portaria = parse_date(request.form.get("data_portaria"))
    observacao = (request.form.get("observacao") or "").strip()[:240]

    if not func_ids:
        flash("Selecione pelo menos um servidor para renovar para o novo exercício.", "error")
        return redirect(url_for("virada_exercicio_painel"))
    if not nova_dt_inicio:
        flash("Informe a Nova Data de Início do exercício.", "error")
        return redirect(url_for("virada_exercicio_painel"))

    try:
        res = ficha_service.executar_virada_exercicio(
            db=db,
            models={
                "Funcionario": Funcionario,
                "HistoricoVinculoExercicio": HistoricoVinculoExercicio,
            },
            user=current_user,
            func_ids=[int(x) for x in func_ids if str(x).isdigit()],
            ano_destino=ano_destino,
            nova_dt_inicio=nova_dt_inicio,
            nova_dt_termino=nova_dt_termino,
            tipo_reajuste=tipo_reajuste,
            valor_reajuste=valor_reajuste,
            numero_portaria=numero_portaria,
            data_portaria=data_portaria,
            observacao=observacao,
        )
        if res["ignorados_acesso"] > 0:
            registrar_violacao_acesso(f"Tentativa de virada em {res['ignorados_acesso']} servidor(es) fora do escopo")

        registrar_log(
            f"VIRADA EXERCICIO {ano_destino}",
            f"{res['renovados']} servidor(es) renovado(s) | Folha: R$ {res['folha_antes']:,.2f} -> R$ {res['folha_depois']:,.2f}",
            nivel="INFO",
            secretaria_id=None if security.has_global_scope(current_user) else current_user.secretaria_id,
        )
        flash(
            f"Virada para o exercício {ano_destino} concluída com sucesso! {res['renovados']} servidor(es) renovado(s) e histórico anterior 100% preservado.",
            "success",
        )
    except Exception as e:
        db.session.rollback()
        flash(f"Erro ao executar virada de exercício: {str(e)}", "error")

    return redirect(url_for("virada_exercicio_painel"))


# ==============================================================================
# MÓDULO FASE 5: CENTRAL ESTRATÉGICA DE CAMPANHAS ELEITORAIS v2 (SIGILOSO)
# ==============================================================================

def _eleitoral_models_ctx():
    return {
        "Secretaria": Secretaria,
        "Funcionario": Funcionario,
        "LocalVotacao": LocalVotacao,
        "Padrinho": Padrinho,
        "normalizar_numero_eleitoral": normalizar_numero_eleitoral,
    }


@app.route("/eleitoral/estrategia", methods=["GET"])
@login_required
@security.require_permission("view_eleitoral")
def eleitoral_estrategia():
    sec_id = request.args.get("secretaria_id", type=int)
    escopo = (request.args.get("escopo") or "todos").strip()
    if escopo not in ("todos", "comissionados_contratados", "comissionado", "contratado", "efetivo"):
        escopo = "todos"
    tipo_zona = (request.args.get("tipo_zona") or "").strip().upper()
    if tipo_zona not in ("", "URBANA", "RURAL"):
        tipo_zona = ""
    padrinho_id = request.args.get("padrinho_id", type=int)
    busca = (request.args.get("busca") or "").strip()

    dados = eleitoral_service.build_central_estrategica_data(
        models=_eleitoral_models_ctx(),
        user=current_user,
        filtro_secretaria_id=sec_id,
        filtro_escopo=escopo,
        filtro_tipo_zona=tipo_zona,
        filtro_padrinho_id=padrinho_id,
        filtro_busca=busca,
    )
    return render_template("eleitoral_estrategia.html", dados=dados)


@app.route("/api/eleitoral/lideranca/salvar", methods=["POST"])
@login_required
@security.require_permission("manage_eleitoral", api=True)
def api_eleitoral_salvar_lideranca():
    data = request.get_json(silent=True) or request.form
    pad_id = data.get("id")
    nome = (data.get("nome") or "").strip().upper()
    categoria = (data.get("categoria") or "LIDERANCA").strip().upper()
    regiao = (data.get("regiao_atuacao") or "").strip().upper() or None
    telefone = (data.get("telefone") or "").strip() or None
    observacoes = (data.get("observacoes") or "").strip() or None
    try:
        meta_base = max(0, int(data.get("meta_base") or 0))
    except (TypeError, ValueError):
        meta_base = 0
    ativo = str(data.get("ativo", "1")).lower() in ("1", "true", "on", "sim")

    if categoria not in eleitoral_service.CATEGORIA_LABELS:
        categoria = "LIDERANCA"

    if pad_id:
        pad = db.session.get(Padrinho, int(pad_id))
        if not pad:
            return jsonify({"success": False, "message": "Liderança não encontrada."}), 404
        if nome and nome != pad.nome:
            if Padrinho.query.filter(Padrinho.nome == nome, Padrinho.id != pad.id).first():
                return jsonify({"success": False, "message": "Já existe outra liderança com este nome."}), 400
            pad.nome = nome
        pad.categoria = categoria
        pad.regiao_atuacao = regiao
        pad.telefone = telefone
        pad.meta_base = meta_base
        pad.observacoes = observacoes
        pad.ativo = ativo
        acao_log = "EDITOU LIDERANCA ELEITORAL"
    else:
        if not nome:
            return jsonify({"success": False, "message": "Informe o nome da liderança."}), 400
        if Padrinho.query.filter_by(nome=nome).first():
            return jsonify({"success": False, "message": "Já existe uma liderança com este nome."}), 400
        pad = Padrinho(
            nome=nome,
            categoria=categoria,
            regiao_atuacao=regiao,
            telefone=telefone,
            meta_base=meta_base,
            observacoes=observacoes,
            ativo=ativo,
        )
        db.session.add(pad)
        acao_log = "CRIOU LIDERANCA ELEITORAL"

    db.session.commit()
    registrar_log(acao_log, f"{pad.nome} [{pad.categoria}] Meta={pad.meta_base}", nivel="SECURITY")
    return jsonify({"success": True, "id": pad.id, "message": f"Liderança '{pad.nome}' salva com sucesso!"})


@app.route("/api/eleitoral/local/coordenadas", methods=["POST"])
@login_required
@security.require_permission("manage_eleitoral", api=True)
def api_eleitoral_salvar_coordenadas():
    data = request.get_json(silent=True) or request.form
    try:
        loc_id = int(data.get("local_id"))
    except (TypeError, ValueError):
        return jsonify({"success": False, "message": "Colégio inválido."}), 400

    loc = db.session.get(LocalVotacao, loc_id)
    if not loc:
        return jsonify({"success": False, "message": "Colégio não encontrado."}), 404

    lat_s = str(data.get("latitude") or "").strip().replace(",", ".")
    lng_s = str(data.get("longitude") or "").strip().replace(",", ".")
    try:
        loc.latitude = float(lat_s) if lat_s else None
        loc.longitude = float(lng_s) if lng_s else None
    except ValueError:
        return jsonify({"success": False, "message": "Latitude/Longitude inválidas."}), 400

    tz = str(data.get("tipo_zona") or loc.tipo_zona or "URBANA").strip().upper()
    if tz in ("URBANA", "RURAL"):
        loc.tipo_zona = tz
    try:
        loc.meta_cobertura = max(0, int(data.get("meta_cobertura") or 0))
    except (TypeError, ValueError):
        pass

    db.session.commit()
    registrar_log("ATUALIZOU COORDENADAS COLEGIO", f"{loc.nome} ({loc.tipo_zona}, Meta={loc.meta_cobertura})", nivel="SECURITY")
    return jsonify({"success": True, "message": f"Georreferenciamento e meta de '{loc.nome}' atualizados!"})


@app.route("/eleitoral/caderno_campo", methods=["GET"])
@login_required
@security.require_permission("view_eleitoral")
def eleitoral_caderno_campo():
    local_id = request.args.get("local_id", type=int)
    sec_id = request.args.get("secretaria_id", type=int)
    escopo = (request.args.get("escopo") or "todos").strip()

    dados = eleitoral_service.build_caderno_campo_data(
        models=_eleitoral_models_ctx(),
        local_id=local_id,
        secretaria_id=sec_id,
        escopo=escopo,
    )
    registrar_log(
        "IMPRIMIU CADERNO CAMPO ELEITORAL",
        f"local_id={local_id or 'TODOS'} | escopo={escopo} | total={dados['total_geral']}",
        nivel="SECURITY",
    )
    return render_template(
        "eleitoral_caderno_campo.html",
        dados=dados,
        emitido_por=current_user.nome_completo or current_user.username,
        emitido_ip=request.remote_addr or "N/D",
    )


@app.route("/eleitoral/dossie_lideranca/<int:padrinho_id>", methods=["GET"])
@login_required
@security.require_permission("view_eleitoral")
def eleitoral_dossie_lideranca(padrinho_id):
    pode_ver_folha = security.has_permission(current_user, "view_folha")
    dados = eleitoral_service.build_dossie_lideranca_data(
        models=_eleitoral_models_ctx(),
        padrinho_id=padrinho_id,
        pode_ver_folha=pode_ver_folha,
    )
    if not dados:
        flash("Liderança não encontrada.", "error")
        return redirect(url_for("eleitoral_estrategia"))

    registrar_log(
        "IMPRIMIU DOSSIE LIDERANCA",
        f"{dados['lideranca'].nome} ({dados['total_indicados']} indicados)",
        nivel="SECURITY",
    )
    return render_template(
        "eleitoral_dossie_lideranca.html",
        dados=dados,
        emitido_por=current_user.nome_completo or current_user.username,
        emitido_ip=request.remote_addr or "N/D",
    )


@app.route("/eleitoral/exportar_excel", methods=["GET"])
@login_required
@security.require_permission("view_eleitoral")
def eleitoral_exportar_excel():
    sec_id = request.args.get("secretaria_id", type=int)
    escopo = (request.args.get("escopo") or "todos").strip()
    tipo_zona = (request.args.get("tipo_zona") or "").strip().upper()
    padrinho_id = request.args.get("padrinho_id", type=int)
    busca = (request.args.get("busca") or "").strip()

    dados = eleitoral_service.build_central_estrategica_data(
        models=_eleitoral_models_ctx(),
        user=current_user,
        filtro_secretaria_id=sec_id,
        filtro_escopo=escopo,
        filtro_tipo_zona=tipo_zona,
        filtro_padrinho_id=padrinho_id,
        filtro_busca=busca,
    )
    xlsx_bytes = eleitoral_service.export_eleitoral_excel_bytes(dados)
    registrar_log(
        "EXPORTOU EXCEL ELEITORAL",
        f"escopo={escopo} | colegios={dados['kpis']['total_colegios']} | liderancas={dados['kpis']['total_liderancas']}",
        nivel="SECURITY",
    )
    stamp = datetime.now().strftime("%Y%m%d_%H%M")
    return Response(
        xlsx_bytes,
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={
            "Content-Disposition": f"attachment;filename=central_eleitoral_{stamp}.xlsx"
        },
    )


# ==============================================================================
# MÓDULO COMPLETO DE BACKUP & RESTAURAÇÃO (FULL SYSTEM ENCRYPTED SNAPSHOT)
# ==============================================================================

def _is_backup_admin():
    return security.has_permission(current_user, "manage_backup")


def _get_backup_csrf_token():
    return security.get_csrf_token()


def _validate_backup_csrf():
    return security.validate_csrf_request()


def _formatar_tamanho(num_bytes):
    try:
        n = float(num_bytes or 0)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024.0 or unit == "GB":
            return f"{n:.2f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024.0
    return f"{n:.2f} GB"


@app.route("/admin/backup", methods=["GET"])
@login_required
def admin_backup():
    if not _is_backup_admin():
        flash("Acesso negado: Apenas administradores podem acessar o Módulo de Backup e Restauração.", "error")
        return redirect(url_for("sistema"))

    inventario = backup_service.get_system_inventory(db, app.root_path)
    bkp_dir = backup_service.get_backup_dir(app.root_path)

    historico_db = (
        BackupHistorico.query.order_by(BackupHistorico.data_hora.desc())
        .limit(50)
        .all()
    )

    fuso_br = pytz.timezone("America/Sao_Paulo")
    historico_lista = []
    ultimo_backup_ok = None

    for item in historico_db:
        caminho = os.path.join(bkp_dir, os.path.basename(item.nome_arquivo))
        disponivel = os.path.isfile(caminho)
        dt_br = (
            pytz.utc.localize(item.data_hora).astimezone(fuso_br)
            if item.data_hora
            else None
        )
        entry = {
            "id": item.id,
            "nome_arquivo": item.nome_arquivo,
            "tipo": item.tipo,
            "status": item.status,
            "tamanho_bytes": item.tamanho_bytes or 0,
            "tamanho_fmt": _formatar_tamanho(item.tamanho_bytes),
            "sha256": item.sha256 or "",
            "total_tabelas": item.total_tabelas or 0,
            "total_registros": item.total_registros or 0,
            "total_arquivos": item.total_arquivos or 0,
            "origem_banco": item.origem_banco or "",
            "observacao": item.observacao or "",
            "criado_por_nome": item.criado_por_nome or "Sistema",
            "ip_origem": item.ip_origem or "",
            "data_hora_fmt": dt_br.strftime("%d/%m/%Y às %H:%M:%S") if dt_br else "---",
            "disponivel": disponivel,
        }
        historico_lista.append(entry)
        if ultimo_backup_ok is None and item.tipo in ("MANUAL", "PRE_RESTORE") and item.status == "CONCLUIDO":
            ultimo_backup_ok = {
                "data_hora_fmt": entry["data_hora_fmt"],
                "dias_atras": (datetime.utcnow() - item.data_hora).days if item.data_hora else 999,
                "nome_arquivo": item.nome_arquivo,
            }

    return render_template(
        "admin_backup.html",
        inventario=inventario,
        total_media_fmt=_formatar_tamanho(inventario["total_media_bytes"]),
        historico=historico_lista,
        ultimo_backup_ok=ultimo_backup_ok,
        csrf_token=_get_backup_csrf_token(),
        role=current_user.role,
        is_admin=current_user.is_admin,
    )


@app.route("/api/backup/gerar", methods=["POST"])
@login_required
def api_backup_gerar():
    if not _is_backup_admin():
        return jsonify({"success": False, "message": "Acesso não autorizado."}), 403
    if not _validate_backup_csrf():
        return jsonify({"success": False, "message": "Token de segurança inválido. Recarregue a página."}), 400

    data = request.get_json(silent=True) or request.form
    senha_backup = (data.get("backup_password") or "").strip()
    confirmar_senha = (data.get("backup_password_confirm") or "").strip()
    observacao = (data.get("observacao") or "").strip()[:300]

    if len(senha_backup) < 8:
        return jsonify({"success": False, "message": "A senha de criptografia do backup deve ter no mínimo 8 caracteres."}), 400
    if senha_backup != confirmar_senha:
        return jsonify({"success": False, "message": "As senhas do backup não coincidem."}), 400

    try:
        resultado = backup_service.create_full_backup(
            db=db,
            app_root=app.root_path,
            password=senha_backup,
            created_by=current_user.username,
            prefix="gestoor360_full",
            observacao=observacao,
        )
        manifest = resultado["manifest"]
        totals = manifest["totals"]

        registro = BackupHistorico(
            nome_arquivo=resultado["filename"],
            tipo="MANUAL",
            status="CONCLUIDO",
            tamanho_bytes=resultado["size_bytes"],
            sha256=resultado["sha256"],
            total_tabelas=totals["tables"],
            total_registros=totals["records"],
            total_arquivos=totals["media_files"],
            origem_banco=manifest["source_dialect"],
            observacao=observacao or "Backup completo sob demanda",
            criado_por_id=current_user.id,
            criado_por_nome=current_user.username,
            ip_origem=request.remote_addr,
            data_hora=datetime.utcnow(),
        )
        db.session.add(registro)
        db.session.commit()

        registrar_log(
            "GEROU BACKUP COMPLETO",
            f"{resultado['filename']} ({totals['records']} registros, {totals['media_files']} mídias, {_formatar_tamanho(resultado['size_bytes'])})",
        )

        return jsonify(
            {
                "success": True,
                "message": "Backup completo gerado e criptografado com sucesso!",
                "backup": {
                    "id": registro.id,
                    "filename": resultado["filename"],
                    "size_bytes": resultado["size_bytes"],
                    "size_fmt": _formatar_tamanho(resultado["size_bytes"]),
                    "sha256": resultado["sha256"],
                    "totals": totals,
                    "download_url": url_for("admin_backup_download", backup_id=registro.id),
                },
            }
        )
    except backup_service.BackupError as e:
        return jsonify({"success": False, "message": str(e)}), 400
    except Exception as e:
        db.session.rollback()
        return jsonify({"success": False, "message": f"Erro ao gerar backup: {str(e)}"}), 500


@app.route("/admin/backup/download/<int:backup_id>", methods=["GET"])
@login_required
def admin_backup_download(backup_id):
    if not _is_backup_admin():
        flash("Acesso não autorizado.", "error")
        return redirect(url_for("sistema"))

    registro = db.session.get(BackupHistorico, backup_id)
    if not registro:
        flash("Registro de backup não encontrado.", "error")
        return redirect(url_for("admin_backup"))

    safe_name = os.path.basename(registro.nome_arquivo)
    caminho = os.path.join(backup_service.get_backup_dir(app.root_path), safe_name)
    if not os.path.isfile(caminho):
        flash("O arquivo físico deste backup não está mais disponível no servidor (apenas registro histórico).", "error")
        return redirect(url_for("admin_backup"))

    registrar_log("BAIXOU BACKUP COMPLETO", f"{safe_name} (ID #{backup_id})")
    return send_file(
        caminho,
        as_attachment=True,
        download_name=safe_name,
        mimetype="application/octet-stream",
    )


@app.route("/api/backup/verificar/<int:backup_id>", methods=["POST"])
@login_required
def api_backup_verificar(backup_id):
    if not _is_backup_admin():
        return jsonify({"success": False, "message": "Acesso não autorizado."}), 403
    if not _validate_backup_csrf():
        return jsonify({"success": False, "message": "Token de segurança inválido. Recarregue a página."}), 400

    registro = db.session.get(BackupHistorico, backup_id)
    if not registro:
        return jsonify({"success": False, "message": "Backup não encontrado."}), 404

    safe_name = os.path.basename(registro.nome_arquivo)
    caminho = os.path.join(backup_service.get_backup_dir(app.root_path), safe_name)
    if not os.path.isfile(caminho):
        return jsonify({"success": False, "message": "Arquivo físico não encontrado no servidor."}), 404

    data = request.get_json(silent=True) or request.form
    senha_backup = (data.get("backup_password") or "").strip()

    try:
        with open(caminho, "rb") as f_in:
            enc_bytes = f_in.read()
        preview, _ = backup_service.inspect_backup_bytes(db, enc_bytes, senha_backup)
        return jsonify(
            {
                "success": True,
                "message": "Integridade 100% verificada! Todas as tabelas e arquivos passaram na validação AES-256-GCM e SHA-256.",
                "totals": preview["manifest"]["totals"],
                "created_at_br": preview["manifest"]["created_at_br"],
                "sha256": preview["sha256"],
            }
        )
    except backup_service.BackupError as e:
        return jsonify({"success": False, "message": str(e)}), 400
    except Exception as e:
        return jsonify({"success": False, "message": f"Erro ao verificar integridade: {str(e)}"}), 500


@app.route("/api/backup/excluir/<int:backup_id>", methods=["POST"])
@login_required
def api_backup_excluir(backup_id):
    if not _is_backup_admin() or not security.has_permission(current_user, "delete_permanently"):
        return jsonify({"success": False, "message": "Acesso negado: apenas Super Admin (TI) pode excluir backups."}), 403
    if not _validate_backup_csrf():
        return jsonify({"success": False, "message": "Token de segurança inválido. Recarregue a página."}), 400

    data = request.get_json(silent=True) or request.form
    admin_password = data.get("admin_password") or ""
    if not current_user.check_password(admin_password):
        return jsonify({"success": False, "message": "Senha do administrador incorreta."}), 403

    registro = db.session.get(BackupHistorico, backup_id)
    if not registro:
        return jsonify({"success": False, "message": "Backup não encontrado."}), 404

    safe_name = os.path.basename(registro.nome_arquivo)
    caminho = os.path.join(backup_service.get_backup_dir(app.root_path), safe_name)
    try:
        if os.path.isfile(caminho):
            os.remove(caminho)
        registro.status = "ARQUIVO_REMOVIDO"
        db.session.commit()
        registrar_log("REMOVEU ARQUIVO DE BACKUP", f"{safe_name} (ID #{backup_id})")
        return jsonify({"success": True, "message": "Arquivo de backup removido do disco do servidor com sucesso."})
    except Exception as e:
        db.session.rollback()
        return jsonify({"success": False, "message": f"Erro ao remover arquivo: {str(e)}"}), 500


@app.route("/api/backup/inspecionar", methods=["POST"])
@login_required
def api_backup_inspecionar():
    if not _is_backup_admin():
        return jsonify({"success": False, "message": "Acesso não autorizado."}), 403
    if not _validate_backup_csrf():
        return jsonify({"success": False, "message": "Token de segurança inválido. Recarregue a página."}), 400

    senha_backup = (request.form.get("backup_password") or "").strip()
    server_backup_id = request.form.get("backup_id", type=int)

    if not senha_backup:
        return jsonify({"success": False, "message": "Informe a senha de criptografia do arquivo de backup."}), 400

    try:
        if server_backup_id:
            registro = db.session.get(BackupHistorico, server_backup_id)
            if not registro:
                return jsonify({"success": False, "message": "Backup selecionado não encontrado."}), 404
            safe_name = os.path.basename(registro.nome_arquivo)
            caminho = os.path.join(backup_service.get_backup_dir(app.root_path), safe_name)
            if not os.path.isfile(caminho):
                return jsonify({"success": False, "message": "Arquivo físico não está mais disponível no servidor."}), 404
            with open(caminho, "rb") as f_in:
                enc_bytes = f_in.read()
            origem_nome = safe_name
        else:
            arquivo = request.files.get("backup_file")
            if not arquivo or not arquivo.filename:
                return jsonify({"success": False, "message": "Selecione um arquivo '.g360bkp' para inspecionar."}), 400
            enc_bytes = arquivo.read()
            origem_nome = os.path.basename(arquivo.filename)

        preview, _ = backup_service.inspect_backup_bytes(db, enc_bytes, senha_backup)
        staging_token = backup_service.stage_uploaded_backup(app.root_path, enc_bytes)

        manifest = preview["manifest"]
        return jsonify(
            {
                "success": True,
                "staging_token": staging_token,
                "filename": origem_nome,
                "sha256": preview["sha256"],
                "size_fmt": _formatar_tamanho(preview["size_bytes"]),
                "created_at_br": manifest.get("created_at_br"),
                "created_by": manifest.get("created_by"),
                "observacao": manifest.get("observacao") or "",
                "source_dialect": manifest.get("source_dialect"),
                "totals": manifest.get("totals"),
                "comparison": preview["comparison"],
                "warnings": preview["warnings"],
            }
        )
    except backup_service.BackupError as e:
        return jsonify({"success": False, "message": str(e)}), 400
    except Exception as e:
        return jsonify({"success": False, "message": f"Erro ao inspecionar backup: {str(e)}"}), 500


@app.route("/api/backup/restaurar", methods=["POST"])
@login_required
def api_backup_restaurar():
    if not _is_backup_admin():
        return jsonify({"success": False, "message": "Acesso não autorizado."}), 403
    if not _validate_backup_csrf():
        return jsonify({"success": False, "message": "Token de segurança inválido. Recarregue a página."}), 400

    data = request.get_json(silent=True) or request.form
    staging_token = (data.get("staging_token") or "").strip()
    backup_password = (data.get("backup_password") or "").strip()
    admin_password = data.get("admin_password") or ""
    confirm_phrase = (data.get("confirm_phrase") or "").strip().upper()

    if confirm_phrase != "RESTAURAR TUDO":
        return jsonify({"success": False, "message": "Digite exatamente a frase de confirmação: RESTAURAR TUDO"}), 400
    if not current_user.check_password(admin_password):
        return jsonify({"success": False, "message": "Senha do administrador logado está incorreta."}), 403

    admin_id_anterior = current_user.id
    admin_username_anterior = current_user.username
    ip_origem = request.remote_addr
    stg_path = None

    try:
        enc_bytes, stg_path = backup_service.read_staged_backup(app.root_path, staging_token)
        resultado = backup_service.restore_full_backup(
            db=db,
            app_root=app.root_path,
            encrypted_bytes=enc_bytes,
            password=backup_password,
            restored_by=admin_username_anterior,
            safety_password=backup_password,
            post_restore_hook=atualizar_schema,
        )

        # Registra o Auto-Snapshot de Segurança e o Evento de Restauração no BackupHistorico
        sb = resultado["safety_backup"]
        sb_totals = sb["manifest"]["totals"]
        reg_safety = BackupHistorico(
            nome_arquivo=sb["filename"],
            tipo="PRE_RESTORE",
            status="CONCLUIDO",
            tamanho_bytes=sb["size_bytes"],
            sha256=sb["sha256"],
            total_tabelas=sb_totals["tables"],
            total_registros=sb_totals["records"],
            total_arquivos=sb_totals["media_files"],
            origem_banco=sb["manifest"]["source_dialect"],
            observacao=sb["manifest"].get("observacao") or "Snapshot automático pré-restauração",
            criado_por_id=admin_id_anterior,
            criado_por_nome=f"AUTO ({admin_username_anterior})",
            ip_origem=ip_origem,
            data_hora=datetime.utcnow(),
        )
        reg_restore = BackupHistorico(
            nome_arquivo=f"RESTORE_{resultado['backup_created_at'] or ''}".strip(),
            tipo="RESTAURACAO",
            status="CONCLUIDO",
            tamanho_bytes=len(enc_bytes),
            sha256=backup_service._sha256_bytes(enc_bytes),
            total_tabelas=len(resultado["restored_tables"]),
            total_registros=resultado["restored_records"],
            total_arquivos=resultado["restored_media_files"],
            origem_banco=db.engine.dialect.name,
            observacao=f"Restauração completa aplicada a partir do backup de {resultado['backup_created_at']}. Auto-snapshot salvo em {sb['filename']}.",
            criado_por_id=admin_id_anterior,
            criado_por_nome=admin_username_anterior,
            ip_origem=ip_origem,
            data_hora=datetime.utcnow(),
        )
        db.session.add(reg_safety)
        db.session.add(reg_restore)
        db.session.commit()

        # Verifica se o usuário atual ainda existe após a restauração
        user_ainda_existe = db.session.get(User, admin_id_anterior)
        require_relogin = user_ainda_existe is None
        if user_ainda_existe:
            registrar_log(
                "RESTAUROU BACKUP COMPLETO",
                f"Backup de {resultado['backup_created_at']} ({resultado['restored_records']} registros, {resultado['restored_media_files']} mídias)",
            )
        else:
            log_sys = LogAuditoria(
                usuario_id=None,
                acao="RESTAUROU BACKUP COMPLETO",
                alvo=f"Restaurado por {admin_username_anterior} (backup de {resultado['backup_created_at']})",
                ip_origem=ip_origem,
                rota_acessada=request.path[:250],
            )
            db.session.add(log_sys)
            db.session.commit()
            logout_user()

        return jsonify(
            {
                "success": True,
                "message": f"Sistema restaurado com sucesso! {resultado['restored_records']} registros e {resultado['restored_media_files']} arquivos de mídia foram recuperados.",
                "restored_records": resultado["restored_records"],
                "restored_media_files": resultado["restored_media_files"],
                "safety_backup_filename": sb["filename"],
                "safety_backup_download_url": url_for("admin_backup_download", backup_id=reg_safety.id),
                "require_relogin": require_relogin,
            }
        )
    except backup_service.BackupError as e:
        db.session.rollback()
        return jsonify({"success": False, "message": str(e)}), 400
    except Exception as e:
        db.session.rollback()
        return jsonify({"success": False, "message": f"Falha na restauração (rollback aplicado, nenhum dado alterado): {str(e)}"}), 500
    finally:
        if stg_path and os.path.isfile(stg_path):
            try:
                os.remove(stg_path)
            except OSError:
                pass


# ==============================================================================
# MÓDULO GESTOOR SIGN — ASSINATURA ELETRÔNICA PRESENCIAL DE CONTRATOS (OTP SMS)
# ==============================================================================


def _gestoor_sign_models_ctx():
    return {
        "Municipio": Municipio,
        "Secretaria": Secretaria,
        "GestorSecretaria": GestorSecretaria,
        "ModeloContratoSecretaria": ModeloContratoSecretaria,
        "User": User,
        "Funcionario": Funcionario,
        "ContratoGerado": ContratoGerado,
        "DocumentoServidor": DocumentoServidor,
        "ConfiguracaoGestoorSign": ConfiguracaoGestoorSign,
        "AssinaturaContrato": AssinaturaContrato,
        "AssinaturaSmsOtp": AssinaturaSmsOtp,
        "AssinaturaEvento": AssinaturaEvento,
        "AssinaturaDocumentoArquivo": AssinaturaDocumentoArquivo,
    }


def _get_req_info():
    if not has_request_context():
        return {"ip": "", "ua": ""}
    forwarded = (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
    return {
        "ip": forwarded or (request.remote_addr or ""),
        "ua": str(request.user_agent or "")[:250],
    }


def _resolve_timbre_path(contrato):
    cand = os.path.join(app.root_path, "static", "timbre.jpg")
    if contrato and contrato.municipio_id:
        mun = db.session.get(Municipio, contrato.municipio_id)
        if mun and mun.timbre_path:
            p = os.path.join(app.root_path, mun.timbre_path)
            if os.path.isfile(p):
                return p
    return cand if os.path.isfile(cand) else None


@app.route("/gestoor-sign", methods=["GET"])
@login_required
@security.require_permission("view_gestoor_sign")
def gestoor_sign_painel():
    status_filtro = (request.args.get("status") or "").strip().upper()
    busca = (request.args.get("q") or "").strip().upper()

    base_q = security.scope_query(ContratoGerado.query, ContratoGerado, current_user)
    todos = base_q.order_by(ContratoGerado.data_geracao.desc()).all()

    kpis = {
        "aguardando": 0,
        "assinados": 0,
        "pendentes": 0,
        "cancelados": 0,
        "falha_auth": 0,
        "substituidos": 0,
        "total": len(todos),
    }

    assinaturas_por_contrato = {}
    contrato_ids = [c.id for c in todos]
    if contrato_ids:
        sessoes = (
            AssinaturaContrato.query.filter(AssinaturaContrato.contrato_id.in_(contrato_ids))
            .order_by(AssinaturaContrato.id.desc())
            .all()
        )
        for s in sessoes:
            if s.contrato_id not in assinaturas_por_contrato:
                assinaturas_por_contrato[s.contrato_id] = s

    linhas = []
    for c in todos:
        st = c.status_assinatura or gestoor_sign_service.STATUS_AGUARDANDO
        if st == gestoor_sign_service.STATUS_AGUARDANDO:
            kpis["aguardando"] += 1
        elif st == gestoor_sign_service.STATUS_ASSINADO:
            kpis["assinados"] += 1
        elif st == gestoor_sign_service.STATUS_PENDENTE:
            kpis["pendentes"] += 1
        elif st == gestoor_sign_service.STATUS_CANCELADO:
            kpis["cancelados"] += 1
        elif st == gestoor_sign_service.STATUS_FALHA_AUTH:
            kpis["falha_auth"] += 1
        elif st == gestoor_sign_service.STATUS_SUBSTITUIDO:
            kpis["substituidos"] += 1

        if status_filtro and st != status_filtro:
            continue

        sess = assinaturas_por_contrato.get(c.id)
        if busca:
            haystack = " ".join(
                [
                    str(c.num_contrato or ""),
                    str(c.contratado_nome or ""),
                    str(c.contratado_cpf or ""),
                    str(c.codigo_validacao or ""),
                    str(sess.tecnico_nome if sess else ""),
                ]
            ).upper()
            if busca not in haystack:
                continue

        linhas.append(
            {
                "contrato": c,
                "sessao": sess,
                "status": st,
                "status_label": gestoor_sign_service.STATUS_LABELS.get(st, st),
                "modalidade_label": (
                    gestoor_sign_service.MODALIDADE_SMS_LABEL
                    if c.modalidade_assinatura == gestoor_sign_service.MODALIDADE_SMS_CODIGO
                    else "Assinatura Eletrônica Simples (Presencial SMS)"
                ),
                "tecnico_nome": (
                    sess.tecnico_nome
                    if sess
                    else (c.quem_gerou.nome_completo or c.quem_gerou.username if c.quem_gerou else "—")
                ),
            }
        )

    mun_id = security.get_user_municipio_id(current_user)
    cfg = gestoor_sign_service.obter_ou_criar_config_municipio(db, _gestoor_sign_models_ctx(), mun_id)
    sms_diag = sms_service.diagnostico_provedor_sms(
        cfg.sms_provider,
        has_db_comtele_key=bool(cfg.comtele_api_key_enc),
        comtele_panel_mode=cfg.comtele_panel_mode,
        comtele_route_id=cfg.comtele_route_id,
    )

    return render_template(
        "gestoor_sign_painel.html",
        kpis=kpis,
        linhas=linhas,
        status_filtro=status_filtro,
        busca=busca,
        config=cfg,
        sms_diag=sms_diag,
    )


@app.route("/gestoor-sign/contrato/<int:contrato_id>", methods=["GET"])
@login_required
@security.require_permission("operate_gestoor_sign")
def gestoor_sign_assinar(contrato_id):
    contrato = db.session.get(ContratoGerado, contrato_id)
    if not contrato:
        flash("Contrato não encontrado.", "error")
        return redirect(url_for("gestoor_sign_painel"))
    if not security.can_access_record(current_user, contrato):
        registrar_violacao_acesso(f"Gestoor Sign acesso contrato_id={contrato_id}")
        flash("Acesso negado: contrato pertence a outro município ou secretaria.", "error")
        return redirect(url_for("gestoor_sign_painel"))

    models = _gestoor_sign_models_ctx()
    funcionario = gestoor_sign_service.localizar_servidor_do_contrato(db, models, contrato)
    cfg = gestoor_sign_service.obter_ou_criar_config_municipio(db, models, contrato.municipio_id)
    permitido_sms, mod_exigida, msg_mod = gestoor_sign_service.verificar_modalidade_minima(cfg, contrato.tipo_contrato)

    sessao = None
    erro_inicio = None
    if contrato.status_assinatura not in (
        gestoor_sign_service.STATUS_CANCELADO,
        gestoor_sign_service.STATUS_SUBSTITUIDO,
    ):
        try:
            sessao, _ = gestoor_sign_service.obter_ou_criar_sessao_assinatura(
                db=db,
                models=models,
                contrato=contrato,
                funcionario=funcionario,
                user=current_user,
                secret_key=app.config["SECRET_KEY"],
                req_info=_get_req_info(),
            )
        except gestoor_sign_service.GestoorSignError as exc:
            erro_inicio = exc.message
    else:
        sessao = (
            AssinaturaContrato.query.filter_by(contrato_id=contrato.id)
            .order_by(AssinaturaContrato.id.desc())
            .first()
        )

    contrato_ctx = gestoor_sign_service.montar_contexto_contrato_pdf(
        contrato, db, models, formatar_data_extenso, formatar_remuneracao_rs
    )
    etapa_atual = gestoor_sign_service.calcular_etapa_atual(sessao)
    tel_servidor = (funcionario.telefone if funcionario else "") or ""
    ok_tel, _, _, _ = sms_service.normalizar_celular_br(tel_servidor)
    sms_diag = sms_service.diagnostico_provedor_sms(
        cfg.sms_provider,
        has_db_comtele_key=bool(cfg.comtele_api_key_enc),
        comtele_panel_mode=cfg.comtele_panel_mode,
        comtele_route_id=cfg.comtele_route_id,
    )

    qrcode_uri = None
    validar_url = None
    if sessao and sessao.codigo_validacao:
        validar_url = url_for("validar_documento", codigo=sessao.codigo_validacao, _external=True)
        qrcode_uri = gestoor_sign_pdf.gerar_qrcode_data_uri(validar_url)

    local_assinatura_atual = gestoor_sign_service.normalizar_local_assinatura(
        getattr(sessao, "local_assinatura_json", None) if sessao else None
    )

    return render_template(
        "gestoor_sign_assinar.html",
        contrato=contrato,
        contrato_ctx=contrato_ctx,
        funcionario=funcionario,
        sessao=sessao,
        etapa_atual=etapa_atual,
        config=cfg,
        permitido_sms=permitido_sms,
        modalidade_exigida=mod_exigida,
        msg_modalidade=msg_mod,
        telefone_servidor=tel_servidor,
        telefone_valido=ok_tel,
        termo_manifestacao=gestoor_sign_service.TEXTO_MANIFESTACAO_VONTADE,
        sms_diag=sms_diag,
        erro_inicio=erro_inicio,
        qrcode_uri=qrcode_uri,
        validar_url=validar_url,
        local_assinatura_atual=local_assinatura_atual,
    )


@app.route("/api/gestoor-sign/contrato/<int:contrato_id>/confirmar-conferencia", methods=["POST"])
@login_required
@security.require_permission("operate_gestoor_sign", api=True)
def api_gestoor_sign_confirmar_conferencia(contrato_id):
    contrato = db.session.get(ContratoGerado, contrato_id)
    if not contrato:
        return jsonify({"success": False, "message": "Contrato não encontrado."}), 404
    if not security.can_access_record(current_user, contrato):
        registrar_violacao_acesso(f"API Gestoor Sign conferencia contrato_id={contrato_id}")
        return jsonify({"success": False, "message": "Acesso negado."}), 403

    data = request.get_json(silent=True) or request.form or {}
    models = _gestoor_sign_models_ctx()
    funcionario = gestoor_sign_service.localizar_servidor_do_contrato(db, models, contrato)
    cfg = gestoor_sign_service.obter_ou_criar_config_municipio(db, models, contrato.municipio_id)

    try:
        sessao, _ = gestoor_sign_service.obter_ou_criar_sessao_assinatura(
            db, models, contrato, funcionario, current_user, app.config["SECRET_KEY"], _get_req_info()
        )
        res = gestoor_sign_service.confirmar_conferencia_presencial(
            db=db,
            models=models,
            assinatura=sessao,
            contrato=contrato,
            funcionario=funcionario,
            config=cfg,
            user=current_user,
            telefone_confirmado=str(data.get("telefone") or ""),
            presenca_confirmada=bool(data.get("presenca_confirmada")),
            dados_conferidos=bool(data.get("dados_conferidos")),
            local_assinatura=data.get("local_assinatura"),
            secret_key=app.config["SECRET_KEY"],
            timbre_path=_resolve_timbre_path(contrato),
            req_info=_get_req_info(),
            format_data_extenso=formatar_data_extenso,
            format_rem_rs=formatar_remuneracao_rs,
        )
        registrar_log(
            "GESTOOR_SIGN_CONFERENCIA",
            f"Contrato Nº {contrato.num_contrato} (v{contrato.versao}) conferido presencialmente com {sessao.servidor_nome}",
            secretaria_id=contrato.secretaria_id,
        )
        return jsonify({"success": True, **res})
    except gestoor_sign_service.GestoorSignError as exc:
        db.session.rollback()
        return jsonify({"success": False, "message": exc.message, **exc.extra}), exc.status_code
    except Exception as exc:
        db.session.rollback()
        return jsonify({"success": False, "message": f"Erro interno na conferência: {exc}"}), 500


@app.route("/api/gestoor-sign/sessao/<int:assinatura_id>/enviar-sms", methods=["POST"])
@login_required
@security.require_permission("operate_gestoor_sign", api=True)
def api_gestoor_sign_enviar_sms(assinatura_id):
    sessao = db.session.get(AssinaturaContrato, assinatura_id)
    if not sessao:
        return jsonify({"success": False, "message": "Sessão de assinatura não encontrada."}), 404
    contrato = db.session.get(ContratoGerado, sessao.contrato_id)
    if not contrato or not security.can_access_record(current_user, contrato):
        registrar_violacao_acesso(f"API Gestoor Sign enviar SMS assinatura_id={assinatura_id}")
        return jsonify({"success": False, "message": "Acesso negado."}), 403

    models = _gestoor_sign_models_ctx()
    cfg = gestoor_sign_service.obter_ou_criar_config_municipio(db, models, contrato.municipio_id)

    try:
        res = gestoor_sign_service.enviar_codigo_sms_sessao(
            db=db,
            models=models,
            assinatura=sessao,
            contrato=contrato,
            config=cfg,
            user=current_user,
            secret_key=app.config["SECRET_KEY"],
            req_info=_get_req_info(),
        )
        registrar_log(
            "GESTOOR_SIGN_SMS_ENVIADO",
            f"OTP SMS enviado para {sessao.telefone_mascarado} — Contrato Nº {contrato.num_contrato} ({res['provider'].upper()})",
            secretaria_id=contrato.secretaria_id,
        )
        return jsonify({"success": True, **res})
    except gestoor_sign_service.GestoorSignError as exc:
        return jsonify({"success": False, "message": exc.message, **exc.extra}), exc.status_code
    except Exception as exc:
        db.session.rollback()
        return jsonify({"success": False, "message": f"Erro ao enviar SMS: {exc}"}), 500


@app.route("/api/gestoor-sign/sessao/<int:assinatura_id>/validar-otp", methods=["POST"])
@login_required
@security.require_permission("operate_gestoor_sign", api=True)
def api_gestoor_sign_validar_otp(assinatura_id):
    sessao = db.session.get(AssinaturaContrato, assinatura_id)
    if not sessao:
        return jsonify({"success": False, "message": "Sessão de assinatura não encontrada."}), 404
    contrato = db.session.get(ContratoGerado, sessao.contrato_id)
    if not contrato or not security.can_access_record(current_user, contrato):
        registrar_violacao_acesso(f"API Gestoor Sign validar OTP assinatura_id={assinatura_id}")
        return jsonify({"success": False, "message": "Acesso negado."}), 403

    data = request.get_json(silent=True) or request.form or {}
    models = _gestoor_sign_models_ctx()
    cfg = gestoor_sign_service.obter_ou_criar_config_municipio(db, models, contrato.municipio_id)

    try:
        res = gestoor_sign_service.validar_codigo_otp_sessao(
            db=db,
            models=models,
            assinatura=sessao,
            contrato=contrato,
            config=cfg,
            codigo_digitado=str(data.get("codigo") or ""),
            user=current_user,
            secret_key=app.config["SECRET_KEY"],
            req_info=_get_req_info(),
        )
        registrar_log(
            "GESTOOR_SIGN_OTP_VALIDADO",
            f"Código SMS validado para Contrato Nº {contrato.num_contrato} ({sessao.servidor_nome})",
            secretaria_id=contrato.secretaria_id,
        )
        return jsonify({"success": True, **res})
    except gestoor_sign_service.GestoorSignError as exc:
        return jsonify({"success": False, "message": exc.message, **exc.extra}), exc.status_code
    except Exception as exc:
        db.session.rollback()
        return jsonify({"success": False, "message": f"Erro ao validar código: {exc}"}), 500


@app.route("/api/gestoor-sign/sessao/<int:assinatura_id>/confirmar-vontade", methods=["POST"])
@login_required
@security.require_permission("operate_gestoor_sign", api=True)
def api_gestoor_sign_confirmar_vontade(assinatura_id):
    sessao = db.session.get(AssinaturaContrato, assinatura_id)
    if not sessao:
        return jsonify({"success": False, "message": "Sessão de assinatura não encontrada."}), 404
    contrato = db.session.get(ContratoGerado, sessao.contrato_id)
    if not contrato or not security.can_access_record(current_user, contrato):
        registrar_violacao_acesso(f"API Gestoor Sign finalizar assinatura_id={assinatura_id}")
        return jsonify({"success": False, "message": "Acesso negado."}), 403

    data = request.get_json(silent=True) or request.form or {}
    models = _gestoor_sign_models_ctx()
    funcionario = gestoor_sign_service.localizar_servidor_do_contrato(db, models, contrato)
    cfg = gestoor_sign_service.obter_ou_criar_config_municipio(db, models, contrato.municipio_id)
    url_val_base = url_for("validar_documento", _external=True)

    try:
        res = gestoor_sign_service.confirmar_vontade_e_finalizar(
            db=db,
            models=models,
            assinatura=sessao,
            contrato=contrato,
            funcionario=funcionario,
            config=cfg,
            user=current_user,
            declaracao_aceita=bool(data.get("declaracao_aceita")),
            cpf_ultimos4=str(data.get("cpf_ultimos4") or ""),
            confirmacao_servidor_nome=str(data.get("confirmacao_servidor_nome") or ""),
            url_validador_base=url_val_base,
            timbre_path=_resolve_timbre_path(contrato),
            req_info=_get_req_info(),
            format_data_extenso=formatar_data_extenso,
            format_rem_rs=formatar_remuneracao_rs,
        )
        registrar_log(
            "GESTOOR_SIGN_ASSINADO",
            f"Contrato Nº {contrato.num_contrato} (v{contrato.versao}) ASSINADO ELETRONICAMENTE por {sessao.servidor_nome} • Código {res['codigo_validacao']}",
            secretaria_id=contrato.secretaria_id,
        )
        res["download_contrato_url"] = url_for("gestoor_sign_download_contrato", assinatura_id=sessao.id)
        res["download_evidencias_url"] = url_for("gestoor_sign_download_evidencias", assinatura_id=sessao.id)
        return jsonify({"success": True, **res})
    except gestoor_sign_service.GestoorSignError as exc:
        db.session.rollback()
        return jsonify({"success": False, "message": exc.message, **exc.extra}), exc.status_code
    except Exception as exc:
        db.session.rollback()
        return jsonify({"success": False, "message": f"Erro ao selar assinatura eletrônica: {exc}"}), 500


@app.route("/api/gestoor-sign/contrato/<int:contrato_id>/cancelar", methods=["POST"])
@login_required
@security.require_permission("cancel_gestoor_sign", api=True)
def api_gestoor_sign_cancelar(contrato_id):
    contrato = db.session.get(ContratoGerado, contrato_id)
    if not contrato:
        return jsonify({"success": False, "message": "Contrato não encontrado."}), 404
    if not security.can_access_record(current_user, contrato):
        registrar_violacao_acesso(f"API Gestoor Sign cancelar contrato_id={contrato_id}")
        return jsonify({"success": False, "message": "Acesso negado."}), 403

    data = request.get_json(silent=True) or request.form or {}
    sessao = (
        AssinaturaContrato.query.filter_by(contrato_id=contrato.id)
        .order_by(AssinaturaContrato.id.desc())
        .first()
    )
    try:
        res = gestoor_sign_service.cancelar_processo_assinatura(
            db=db,
            models=_gestoor_sign_models_ctx(),
            contrato=contrato,
            assinatura=sessao,
            user=current_user,
            motivo=str(data.get("motivo") or ""),
            req_info=_get_req_info(),
        )
        registrar_log(
            "GESTOOR_SIGN_CANCELADO",
            f"Contrato Nº {contrato.num_contrato} cancelado logicamente. Motivo: {data.get('motivo')}",
            nivel="WARN",
            secretaria_id=contrato.secretaria_id,
        )
        return jsonify({"success": True, **res})
    except gestoor_sign_service.GestoorSignError as exc:
        db.session.rollback()
        return jsonify({"success": False, "message": exc.message}), exc.status_code


@app.route("/api/gestoor-sign/contrato/<int:contrato_id>/nova-versao", methods=["POST"])
@login_required
@security.require_permission("manage_contratos", api=True)
def api_gestoor_sign_nova_versao(contrato_id):
    contrato = db.session.get(ContratoGerado, contrato_id)
    if not contrato:
        return jsonify({"success": False, "message": "Contrato não encontrado."}), 404
    if not security.can_access_record(current_user, contrato):
        registrar_violacao_acesso(f"API Gestoor Sign nova versao contrato_id={contrato_id}")
        return jsonify({"success": False, "message": "Acesso negado."}), 403

    data = request.get_json(silent=True) or request.form or {}
    try:
        novo = gestoor_sign_service.gerar_nova_versao_contrato(
            db=db,
            models=_gestoor_sign_models_ctx(),
            contrato_anterior=contrato,
            user=current_user,
            motivo=str(data.get("motivo") or ""),
            req_info=_get_req_info(),
        )
        registrar_log(
            "GESTOOR_SIGN_NOVA_VERSAO",
            f"Contrato Nº {novo.num_contrato} v{novo.versao} gerado a partir da v{contrato.versao}",
            secretaria_id=novo.secretaria_id,
        )
        return jsonify(
            {
                "success": True,
                "contrato_id": novo.id,
                "versao": novo.versao,
                "assinar_url": url_for("gestoor_sign_assinar", contrato_id=novo.id),
            }
        )
    except gestoor_sign_service.GestoorSignError as exc:
        db.session.rollback()
        return jsonify({"success": False, "message": exc.message}), exc.status_code


@app.route("/api/gestoor-sign/contrato/<int:contrato_id>/historico", methods=["GET"])
@login_required
@security.require_permission("view_gestoor_sign", api=True)
def api_gestoor_sign_historico(contrato_id):
    contrato = db.session.get(ContratoGerado, contrato_id)
    if not contrato:
        return jsonify({"success": False, "message": "Contrato não encontrado."}), 404
    if not security.can_access_record(current_user, contrato):
        registrar_violacao_acesso(f"API Gestoor Sign historico contrato_id={contrato_id}")
        return jsonify({"success": False, "message": "Acesso negado."}), 403

    sessoes = (
        AssinaturaContrato.query.filter_by(contrato_id=contrato.id)
        .order_by(AssinaturaContrato.id.desc())
        .all()
    )
    eventos = (
        AssinaturaEvento.query.filter_by(contrato_id=contrato.id)
        .order_by(AssinaturaEvento.id.asc())
        .all()
    )

    return jsonify(
        {
            "success": True,
            "contrato": {
                "id": contrato.id,
                "num_contrato": contrato.num_contrato,
                "versao": int(getattr(contrato, "versao", 1) or 1),
                "servidor_nome": contrato.contratado_nome,
                "cpf_mascarado": sms_service.mascarar_cpf(contrato.contratado_cpf),
                "status": contrato.status_assinatura,
                "status_label": gestoor_sign_service.STATUS_LABELS.get(contrato.status_assinatura, contrato.status_assinatura),
                "codigo_validacao": contrato.codigo_validacao,
                "hash_sha256": contrato.hash_documento_sha256,
                "data_geracao_brt": gestoor_sign_service.format_brt(contrato.data_geracao),
                "data_assinatura_brt": gestoor_sign_service.format_brt(contrato.data_assinatura_eletronica),
            },
            "sessoes": [
                {
                    "id": s.id,
                    "status": s.status,
                    "modalidade": gestoor_sign_service.MODALIDADE_SMS_LABEL,
                    "telefone_mascarado": s.telefone_mascarado,
                    "tecnico_nome": s.tecnico_nome,
                    "sms_provider": s.sms_provider_utilizado,
                    "sms_message_id": s.sms_provider_message_id,
                    "sms_enviado_brt": gestoor_sign_service.format_brt(s.sms_enviado_em),
                    "sms_validado_brt": gestoor_sign_service.format_brt(s.sms_validado_em),
                    "manifestacao_brt": gestoor_sign_service.format_brt(s.manifestacao_confirmada_em),
                    "assinado_em_brt": gestoor_sign_service.format_brt(s.assinado_em),
                    "codigo_validacao": s.codigo_validacao,
                    "hash_base": s.hash_contrato_base_sha256,
                    "hash_final": s.hash_documento_final_sha256,
                    "download_contrato_url": (
                        url_for("gestoor_sign_download_contrato", assinatura_id=s.id)
                        if s.status == gestoor_sign_service.SESSAO_ASSINADA
                        else None
                    ),
                    "download_evidencias_url": (
                        url_for("gestoor_sign_download_evidencias", assinatura_id=s.id)
                        if s.status == gestoor_sign_service.SESSAO_ASSINADA
                        else None
                    ),
                }
                for s in sessoes
            ],
            "eventos": [
                {
                    "id": e.id,
                    "tipo_evento": e.tipo_evento,
                    "descricao": e.descricao,
                    "ator_tipo": e.ator_tipo,
                    "ip_origem": e.ip_origem,
                    "data_hora_brt": gestoor_sign_service.format_brt(e.data_hora),
                    "hash_curto": (e.hash_evento_atual or "")[:16],
                }
                for e in eventos
            ],
        }
    )


def _servir_pdf_assinatura(assinatura_id: int, tipo_arquivo: str, evento_tipo: str):
    sessao = db.session.get(AssinaturaContrato, assinatura_id)
    if not sessao:
        return "Assinatura não encontrada.", 404
    contrato = db.session.get(ContratoGerado, sessao.contrato_id)
    if not contrato or not security.can_access_record(current_user, contrato):
        registrar_violacao_acesso(f"Download {tipo_arquivo} assinatura_id={assinatura_id}")
        return "Acesso negado.", 403

    arq = (
        AssinaturaDocumentoArquivo.query.filter_by(
            assinatura_id=sessao.id,
            tipo_arquivo=tipo_arquivo,
        )
        .order_by(AssinaturaDocumentoArquivo.id.desc())
        .first()
    )
    if not arq:
        return "Documento PDF selado não encontrado.", 404

    raw_bytes = base64.b64decode(arq.conteudo_b64)
    # Verificação de integridade SHA-256 em tempo real antes de servir
    sha_atual = gestoor_sign_pdf.sha256_bytes(raw_bytes)
    if not hmac.compare_digest(sha_atual, arq.sha256):
        registrar_log(
            "ALERTA_INTEGRIDADE_PDF",
            f"Falha de verificação SHA-256 no arquivo {arq.nome_arquivo} (assinatura_id={sessao.id})",
            nivel="SECURITY",
            secretaria_id=contrato.secretaria_id,
        )
        return "Falha de verificação de integridade criptográfica do documento.", 500

    try:
        gestoor_sign_service.registrar_evento_assinatura(
            db=db,
            models=_gestoor_sign_models_ctx(),
            assinatura=sessao,
            tipo_evento=evento_tipo,
            descricao=f"Download do arquivo {arq.nome_arquivo} realizado por {current_user.username} (SHA-256 íntegro).",
            ator_tipo="TECNICO_RH",
            usuario_id=current_user.id,
            req_info=_get_req_info(),
        )
        db.session.commit()
    except Exception:
        db.session.rollback()

    as_attach = request.args.get("download", "1") != "0"
    return send_file(
        io.BytesIO(raw_bytes),
        mimetype="application/pdf",
        as_attachment=as_attach,
        download_name=arq.nome_arquivo,
    )


@app.route("/gestoor-sign/download/contrato/<int:assinatura_id>", methods=["GET"])
@login_required
@security.require_permission("view_gestoor_sign")
def gestoor_sign_download_contrato(assinatura_id):
    return _servir_pdf_assinatura(assinatura_id, "CONTRATO_ASSINADO_PDF", "DOWNLOAD_CONTRATO")


@app.route("/gestoor-sign/download/evidencias/<int:assinatura_id>", methods=["GET"])
@login_required
@security.require_permission("view_gestoor_sign")
def gestoor_sign_download_evidencias(assinatura_id):
    return _servir_pdf_assinatura(assinatura_id, "RELATORIO_EVIDENCIAS_PDF", "DOWNLOAD_EVIDENCIAS")


@app.route("/gestoor-sign/configuracoes", methods=["GET", "POST"])
@login_required
@security.require_permission("config_gestoor_sign")
def gestoor_sign_configuracoes():
    models = _gestoor_sign_models_ctx()
    mun_id = request.args.get("municipio_id", type=int) or security.get_user_municipio_id(current_user)
    if not mun_id:
        mun_first = Municipio.query.order_by(Municipio.id.asc()).first()
        mun_id = mun_first.id if mun_first else None

    mun = db.session.get(Municipio, mun_id) if mun_id else None
    cfg = gestoor_sign_service.obter_ou_criar_config_municipio(db, models, mun_id)

    if request.method == "POST":
        try:
            # Dados do Município (Multi-Tenant)
            if mun:
                mun.nome = (request.form.get("municipio_nome") or mun.nome).strip()
                mun.uf = (request.form.get("municipio_uf") or mun.uf or "PI").strip().upper()[:2]
                mun.cnpj = (request.form.get("municipio_cnpj") or "").strip() or mun.cnpj
                mun.endereco = (request.form.get("municipio_endereco") or "").strip() or mun.endereco

            # Conformidade Jurídica & Modalidade Mínima
            mod_padrao = (request.form.get("modalidade_minima_padrao") or "SIMPLES").strip().upper()
            if mod_padrao not in ("SIMPLES", "AVANCADA", "QUALIFICADA"):
                mod_padrao = "SIMPLES"
            cfg.modalidade_minima_padrao = mod_padrao

            regras = {}
            for cod, _ in gestoor_sign_service.TIPOS_CONTRATO_PADRAO:
                val = (request.form.get(f"regra_{cod}") or mod_padrao).strip().upper()
                regras[cod] = val if val in ("SIMPLES", "AVANCADA", "QUALIFICADA") else mod_padrao
            cfg.regras_modalidade_json = json.dumps(regras, ensure_ascii=False)

            cfg.ato_normativo_referencia = (request.form.get("ato_normativo_referencia") or "").strip()[:250]
            val_jur = (request.form.get("validacao_juridica_status") or "PENDENTE").strip().upper()
            cfg.validacao_juridica_status = val_jur if val_jur in ("PENDENTE", "APROVADO_JURIDICO") else "PENDENTE"
            cfg.validacao_juridica_obs = (request.form.get("validacao_juridica_obs") or "").strip()

            # Parâmetros de Segurança OTP SMS
            cfg.otp_tamanho = max(6, min(request.form.get("otp_tamanho", type=int) or 6, 8))
            cfg.otp_expiracao_segundos = max(60, min(request.form.get("otp_expiracao_segundos", type=int) or 300, 1800))
            cfg.otp_max_tentativas = max(1, min(request.form.get("otp_max_tentativas", type=int) or 3, 10))
            cfg.otp_max_reenvios = max(0, min(request.form.get("otp_max_reenvios", type=int) or 3, 10))
            cfg.otp_cooldown_reenvio_segundos = max(15, min(request.form.get("otp_cooldown_reenvio_segundos", type=int) or 60, 600))
            cfg.bloqueio_minutos = max(5, min(request.form.get("bloqueio_minutos", type=int) or 30, 1440))

            prov = (request.form.get("sms_provider") or "comtele").strip().lower()
            if prov in ("comtele", "twilio", "zenvia", "homologacao_local"):
                if prov == "homologacao_local" and sms_service.is_production_environment():
                    flash("O modo 'homologacao_local' não é permitido em produção. Mantido provedor Comtele.", "error")
                    cfg.sms_provider = "comtele"
                else:
                    cfg.sms_provider = prov
            cfg.sms_remetente = (request.form.get("sms_remetente") or "GESTOOR360").strip()[:20]
            panel_mode_form = (request.form.get("comtele_panel_mode") or "novo").strip().lower()
            cfg.comtele_panel_mode = "antigo" if panel_mode_form == "antigo" else "novo"
            cfg.comtele_route_id = max(1, request.form.get("comtele_route_id", type=int) or 17)

            # Chave x-api-key Comtele salva cifrada (AES-256-GCM) — só sobrescreve se preenchida ou se marcar limpar
            nova_chave_comtele = (request.form.get("comtele_api_key") or "").strip()
            limpar_chave_comtele = request.form.get("limpar_comtele_api_key") == "1"
            if limpar_chave_comtele:
                cfg.comtele_api_key_enc = None
            elif nova_chave_comtele:
                cfg.comtele_api_key_enc = gestoor_sign_service.cifrar_dado_sensivel(
                    nova_chave_comtele, app.config["SECRET_KEY"]
                )

            cfg.arquivar_ged_automatico = request.form.get("arquivar_ged_automatico") == "1"

            # Assinaturas fixas do contrato (Secretaria + 2 Testemunhas)
            cfg.testemunha1_nome = (request.form.get("testemunha1_nome") or "").strip().upper()[:150] or None
            cfg.testemunha1_cpf = (request.form.get("testemunha1_cpf") or "").strip()[:20] or None
            cfg.testemunha2_nome = (request.form.get("testemunha2_nome") or "").strip().upper()[:150] or None
            cfg.testemunha2_cpf = (request.form.get("testemunha2_cpf") or "").strip()[:20] or None

            campos_assinatura = [
                ("assinatura_secretaria", "remover_assinatura_secretaria", "assinatura_secretaria_b64", "Assinatura da Secretaria"),
                ("testemunha1_assinatura", "remover_testemunha1_assinatura", "testemunha1_assinatura_b64", "Assinatura da Testemunha 1"),
                ("testemunha2_assinatura", "remover_testemunha2_assinatura", "testemunha2_assinatura_b64", "Assinatura da Testemunha 2"),
            ]
            for campo_file, campo_rem, attr_db, rotulo in campos_assinatura:
                if request.form.get(campo_rem) == "1":
                    setattr(cfg, attr_db, None)
                arq_up = request.files.get(campo_file)
                if arq_up and arq_up.filename:
                    ok_img, img_b64, err_img = gestoor_sign_service.validar_imagem_assinatura_upload(arq_up)
                    if not ok_img:
                        db.session.rollback()
                        flash(f"{rotulo}: {err_img}", "error")
                        return redirect(url_for("gestoor_sign_configuracoes"))
                    if img_b64:
                        setattr(cfg, attr_db, img_b64)

            cfg.atualizado_por_id = current_user.id
            cfg.atualizado_em = datetime.utcnow()

            db.session.commit()
            registrar_log(
                "CONFIG_GESTOOR_SIGN",
                f"Configurações do Gestoor Sign atualizadas para {mun.nome if mun else 'Município'} (Provedor: {cfg.sms_provider}/{cfg.comtele_panel_mode}, Rota: {cfg.comtele_route_id}, Modalidade padrão: {cfg.modalidade_minima_padrao})",
            )
            flash("Configurações do Gestoor Sign salvas com sucesso!", "success")
            return redirect(url_for("gestoor_sign_configuracoes"))
        except Exception as exc:
            db.session.rollback()
            flash(f"Erro ao salvar configurações: {exc}", "error")

    try:
        regras_atual = json.loads(cfg.regras_modalidade_json or "{}")
    except Exception:
        regras_atual = {}

    return render_template(
        "gestoor_sign_config.html",
        municipio=mun,
        config=cfg,
        regras_atual=regras_atual,
        tipos_contrato=gestoor_sign_service.TIPOS_CONTRATO_PADRAO,
        sms_diag=sms_service.diagnostico_provedor_sms(
            cfg.sms_provider,
            has_db_comtele_key=bool(cfg.comtele_api_key_enc),
            comtele_panel_mode=cfg.comtele_panel_mode,
            comtele_route_id=cfg.comtele_route_id,
        ),
    )


@app.route("/api/gestoor-sign/comtele/rotas", methods=["POST"])
@login_required
@security.require_permission("config_gestoor_sign", api=True)
def api_gestoor_sign_comtele_rotas():
    """Consulta rotas SMS disponíveis no Painel Novo Comtele (GET https://api.comtele.com.br/routes)."""
    data = request.get_json(silent=True) or {}
    mun_id = security.get_user_municipio_id(current_user)
    cfg = gestoor_sign_service.obter_ou_criar_config_municipio(db, _gestoor_sign_models_ctx(), mun_id)
    api_key = (data.get("api_key") or "").strip() or gestoor_sign_service.obter_comtele_api_key(
        cfg, app.config["SECRET_KEY"]
    )
    try:
        rotas = sms_service.listar_rotas_comtele(api_key=api_key)
        return jsonify({"success": True, "rotas": rotas})
    except sms_service.SMSProviderError as exc:
        return jsonify({"success": False, "message": str(exc)}), 400


@app.route("/api/gestoor-sign/comtele/testar-sms", methods=["POST"])
@login_required
@security.require_permission("config_gestoor_sign", api=True)
def api_gestoor_sign_comtele_testar_sms():
    """Dispara um SMS de teste real via Comtele para validar x-api-key e rota antes de operar."""
    data = request.get_json(silent=True) or {}
    telefone = (data.get("telefone") or "").strip()
    mun_id = security.get_user_municipio_id(current_user)
    cfg = gestoor_sign_service.obter_ou_criar_config_municipio(db, _gestoor_sign_models_ctx(), mun_id)
    mun = db.session.get(Municipio, cfg.municipio_id) if cfg.municipio_id else None

    api_key = (data.get("api_key") or "").strip() or gestoor_sign_service.obter_comtele_api_key(
        cfg, app.config["SECRET_KEY"]
    )
    panel_mode = (data.get("panel_mode") or cfg.comtele_panel_mode or "novo").strip().lower()
    try:
        route_id = int(data.get("route_id") or cfg.comtele_route_id or 17)
    except (TypeError, ValueError):
        route_id = 17

    try:
        res = sms_service.enviar_sms_teste(
            telefone_raw=telefone,
            municipio_nome=mun.nome if mun else "Gestoor360",
            comtele_api_key=api_key,
            comtele_panel_mode=panel_mode,
            comtele_route_id=route_id,
            sender=cfg.sms_remetente or "GESTOOR360",
        )
        registrar_log(
            "COMTELE_TESTE_SMS",
            f"SMS de teste enviado via Comtele ({panel_mode}, rota {route_id}) para {sms_service.mascarar_telefone(telefone)} • ID: {res.message_id}",
        )
        return jsonify(
            {
                "success": True,
                "message": f"SMS de teste aceito pela Comtele! Protocolo: {res.message_id}",
                "message_id": res.message_id,
                "detail": res.detail,
            }
        )
    except sms_service.SMSProviderError as exc:
        return jsonify({"success": False, "message": str(exc)}), 400


# ==============================================================================
# MÓDULO EXTRA PWA — SERVIDOR 360 (APP DO SERVIDOR MUNICIPAL)
# ==============================================================================


def obter_ip_cliente() -> str:
    xff = (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
    return (xff or request.remote_addr or "0.0.0.0")[:50]


def _obter_municipio_app(funcionario=None):
    if funcionario and getattr(funcionario, "municipio", None):
        return funcionario.municipio
    if funcionario and getattr(funcionario, "secretaria", None) and getattr(funcionario.secretaria, "municipio", None):
        return funcionario.secretaria.municipio
    mun = Municipio.query.filter_by(ativo=True).order_by(Municipio.id.asc()).first()
    return mun


def _buscar_funcionario_por_cpf(cpf_raw: str):
    cpf_limpo = app_servidor_service.normalizar_cpf(cpf_raw)
    if len(cpf_limpo) != 11:
        return None
    func_obj = (
        Funcionario.query.filter_by(cpf_limpo=cpf_limpo)
        .order_by(Funcionario.ativo.desc(), Funcionario.validado.desc(), Funcionario.id.desc())
        .first()
    )
    if func_obj:
        return func_obj
    cpf_fmt = app_servidor_service.formatar_cpf(cpf_limpo)
    return (
        Funcionario.query.filter(
            (Funcionario.cpf == cpf_fmt) | (Funcionario.cpf == cpf_limpo)
        )
        .order_by(Funcionario.ativo.desc(), Funcionario.validado.desc(), Funcionario.id.desc())
        .first()
    )


def _obter_servidor_app_autenticado():
    """Retorna (funcionario, conta) se a sessão do PWA estiver válida, senão (None, None)."""
    func_id = session.get("app_servidor_id")
    if not func_id:
        return None, None
    func_obj = db.session.get(Funcionario, int(func_id))
    if not func_obj or not getattr(func_obj, "ativo", True) or not getattr(func_obj, "validado", False):
        session.pop("app_servidor_id", None)
        return None, None
    conta = ServidorContaApp.query.filter_by(funcionario_id=func_obj.id).first()
    if not conta or not conta.ativo or not conta.primeiro_acesso_concluido:
        session.pop("app_servidor_id", None)
        return None, None
    # Mantém compatibilidade com rotas unificadas de atestado (/portal/servidor/atestado/download)
    session["servidor_id"] = func_obj.id
    session["servidor_nome"] = func_obj.nome
    session["servidor_cpf"] = func_obj.cpf
    return func_obj, conta


@app.route("/app-servidor/manifest.json")
def app_servidor_manifest():
    app_servidor_service.garantir_icones_pwa(os.path.join(app.root_path, "static"))
    manifest = {
        "id": "/app-servidor/",
        "name": app_servidor_service.APP_FULL_NAME,
        "short_name": app_servidor_service.APP_SHORT_NAME,
        "description": "Aplicativo oficial de utilidade pública municipal para acesso aos dados cadastrais, contrato assinado, solicitações e atestados do servidor.",
        "lang": "pt-BR",
        "start_url": "/app-servidor/?source=pwa",
        "scope": "/app-servidor/",
        "display": "standalone",
        "display_override": ["standalone", "minimal-ui"],
        "orientation": "portrait",
        "background_color": app_servidor_service.APP_BG_COLOR,
        "theme_color": app_servidor_service.APP_THEME_COLOR,
        "categories": ["government", "utilities", "productivity"],
        "icons": [
            {
                "src": "/static/pwa/icon-192.png",
                "sizes": "192x192",
                "type": "image/png",
                "purpose": "any",
            },
            {
                "src": "/static/pwa/icon-512.png",
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "any",
            },
            {
                "src": "/static/pwa/icon-maskable-512.png",
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "maskable",
            },
        ],
        "shortcuts": [
            {
                "name": "Folha de Ponto",
                "short_name": "Ponto",
                "url": "/app-servidor/ponto",
                "icons": [{"src": "/static/pwa/icon-192.png", "sizes": "192x192"}],
            },
            {
                "name": "Minha Documentação",
                "short_name": "Docs",
                "url": "/app-servidor/dados",
                "icons": [{"src": "/static/pwa/icon-192.png", "sizes": "192x192"}],
            },
            {
                "name": "Meu Contrato",
                "short_name": "Contrato",
                "url": "/app-servidor/contratos",
                "icons": [{"src": "/static/pwa/icon-192.png", "sizes": "192x192"}],
            },
        ],
    }
    resp = Response(
        json.dumps(manifest, ensure_ascii=False),
        mimetype="application/manifest+json",
    )
    resp.headers["Cache-Control"] = "public, max-age=3600"
    return resp


@app.route("/app-servidor/sw.js")
def app_servidor_sw():
    sw_code = """/* SERVIDOR 360 — Service Worker (LGPD-safe: nunca faz cache de dados autenticados ou PDFs) */
const CACHE_NAME = 'servidor360-shell-v1';
const SHELL_ASSETS = [
  '/app-servidor/offline',
  '/static/pwa/icon-192.png',
  '/static/pwa/icon-512.png',
  '/static/pwa/apple-touch-icon.png',
  '/static/logo.png'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(SHELL_ASSETS))
      .then(() => self.skipWaiting())
      .catch(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // Nunca armazena em cache APIs, downloads de PDF/anexos ou páginas autenticadas
  if (
    url.pathname.startsWith('/app-servidor/api/') ||
    url.pathname.includes('/arquivo/') ||
    url.pathname.includes('/download') ||
    url.pathname.includes('/anexo')
  ) {
    return;
  }

  // Assets estáticos seguros (ícones e logo) -> Cache-First
  if (url.pathname.startsWith('/static/pwa/') || url.pathname === '/static/logo.png') {
    event.respondWith(
      caches.match(req).then((cached) => cached || fetch(req).then((res) => {
        if (res && res.status === 200) {
          const copy = res.clone();
          caches.open(CACHE_NAME).then((c) => c.put(req, copy));
        }
        return res;
      }))
    );
    return;
  }

  // Navegação -> Network-First com tela offline amigável
  if (req.mode === 'navigate' && url.pathname.startsWith('/app-servidor')) {
    event.respondWith(
      fetch(req).catch(() => caches.match('/app-servidor/offline'))
    );
  }
});

// ==================== NOTIFICAÇÕES PUSH REAIS (WEB PUSH) ====================
self.addEventListener('push', (event) => {
  let data = {
    title: 'SERVIDOR 360',
    body: 'Você recebeu uma nova atualização do RH.',
    url: '/app-servidor/inicio',
    tag: 'servidor360',
    icon: '/static/pwa/icon-192.png',
    badge: '/static/pwa/icon-192.png',
    vibrate: [180, 70, 180]
  };
  if (event.data) {
    try {
      const parsed = event.data.json();
      data = Object.assign(data, parsed || {});
    } catch (e) {
      data.body = event.data.text() || data.body;
    }
  }
  event.waitUntil(
    self.registration.showNotification(data.title, {
      body: data.body,
      icon: data.icon || '/static/pwa/icon-192.png',
      badge: data.badge || '/static/pwa/icon-192.png',
      vibrate: data.vibrate || [180, 70, 180],
      tag: data.tag || 'servidor360',
      renotify: true,
      data: { url: data.url || '/app-servidor/inicio' }
    })
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const targetUrl = (event.notification.data && event.notification.data.url) || '/app-servidor/inicio';
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clientList) => {
      for (const client of clientList) {
        if (client.url.includes('/app-servidor') && 'focus' in client) {
          if ('navigate' in client) client.navigate(targetUrl);
          return client.focus();
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
    })
  );
});
"""
    resp = Response(sw_code, mimetype="application/javascript")
    resp.headers["Service-Worker-Allowed"] = "/app-servidor/"
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return resp


@app.route("/app-servidor/offline")
def app_servidor_offline():
    mun = _obter_municipio_app()
    return render_template("app_servidor_offline.html", municipio=mun)


@app.route("/app-servidor")
@app.route("/app-servidor/")
def app_servidor_acesso():
    func_obj, _ = _obter_servidor_app_autenticado()
    if func_obj:
        return redirect(url_for("app_servidor_inicio"))
    mun = _obter_municipio_app()
    return render_template(
        "app_servidor_acesso.html",
        saudacao=app_servidor_service.saudacao_horario(),
        municipio=mun,
    )


@app.route("/app-servidor/entrar", methods=["GET", "POST"])
def app_servidor_entrar():
    func_obj, _ = _obter_servidor_app_autenticado()
    if func_obj:
        return redirect(url_for("app_servidor_inicio"))

    mun = _obter_municipio_app()
    if request.method == "POST":
        client_ip = obter_ip_cliente()
        rate_key = f"app_srv_login:{client_ip}"
        limited, retry_after = security.login_rate_limiter.is_limited(
            rate_key, max_attempts=12, window_seconds=300
        )
        if limited:
            flash(
                f"Muitas tentativas de acesso. Aguarde {retry_after} segundos para tentar novamente.",
                "error",
            )
            return render_template("app_servidor_login.html", municipio=mun)

        cpf_raw = request.form.get("cpf", "").strip()
        senha = request.form.get("senha", "")

        func_found = _buscar_funcionario_por_cpf(cpf_raw)
        if not func_found:
            security.login_rate_limiter.register_failure(rate_key)
            flash("CPF ou senha inválidos.", "error")
            return render_template("app_servidor_login.html", municipio=mun, cpf_informado=cpf_raw)

        if not getattr(func_found, "ativo", True):
            flash("Seu vínculo consta como inativo. Procure o RH da sua secretaria.", "error")
            return render_template("app_servidor_login.html", municipio=mun, cpf_informado=cpf_raw)

        if not getattr(func_found, "validado", False):
            flash("Seu cadastro ainda aguarda validação oficial do RH.", "error")
            return render_template("app_servidor_login.html", municipio=mun, cpf_informado=cpf_raw)

        conta = ServidorContaApp.query.filter_by(funcionario_id=func_found.id).first()
        if not conta or not conta.primeiro_acesso_concluido:
            flash(
                "Você ainda não ativou seu acesso no SERVIDOR 360. Utilize a opção 'Primeiro Acesso' para validar sua identidade facial e criar sua senha.",
                "warning",
            )
            return redirect(url_for("app_servidor_primeiro_acesso"))

        if not conta.ativo:
            flash("Sua conta do aplicativo foi suspensa pelo RH. Procure sua secretaria.", "error")
            return render_template("app_servidor_login.html", municipio=mun, cpf_informado=cpf_raw)

        agora = datetime.utcnow()
        if conta.bloqueado_ate and conta.bloqueado_ate > agora:
            restante = max(1, int((conta.bloqueado_ate - agora).total_seconds() // 60) + 1)
            flash(
                f"Acesso temporariamente bloqueado por tentativas incorretas. Tente novamente em {restante} minuto(s).",
                "error",
            )
            return render_template("app_servidor_login.html", municipio=mun, cpf_informado=cpf_raw)

        if not conta.check_password(senha):
            security.login_rate_limiter.register_failure(rate_key)
            conta.tentativas_falhas = (conta.tentativas_falhas or 0) + 1
            if conta.tentativas_falhas >= app_servidor_service.MAX_LOGIN_ATTEMPTS:
                conta.bloqueado_ate = agora + timedelta(minutes=app_servidor_service.LOCKOUT_MINUTES)
            db.session.commit()
            flash("CPF ou senha inválidos.", "error")
            return render_template("app_servidor_login.html", municipio=mun, cpf_informado=cpf_raw)

        # Login bem-sucedido
        security.login_rate_limiter.reset(rate_key)
        conta.tentativas_falhas = 0
        conta.bloqueado_ate = None
        conta.ultimo_login_em = agora
        conta.ultimo_login_ip = client_ip
        conta.ultimo_user_agent = (request.headers.get("User-Agent") or "")[:250]
        db.session.commit()

        session["app_servidor_id"] = func_found.id
        session["servidor_id"] = func_found.id
        session["servidor_nome"] = func_found.nome
        session["servidor_cpf"] = func_found.cpf
        session.permanent = True
        return redirect(url_for("app_servidor_inicio"))

    return render_template("app_servidor_login.html", municipio=mun)


@app.route("/app-servidor/sair")
def app_servidor_sair():
    for key in ("app_servidor_id", "app_onboarding", "app_recuperacao", "servidor_id", "servidor_nome", "servidor_cpf"):
        session.pop(key, None)
    flash("Você saiu do SERVIDOR 360 com segurança.", "success")
    return redirect(url_for("app_servidor_acesso"))


@app.route("/app-servidor/recuperar-senha")
def app_servidor_recuperar_senha():
    func_obj, _ = _obter_servidor_app_autenticado()
    if func_obj:
        return redirect(url_for("app_servidor_inicio"))
    mun = _obter_municipio_app()
    return render_template(
        "app_servidor_recuperar_senha.html",
        municipio=mun,
        facial_max_distance=app_servidor_service.FACIAL_MAX_DISTANCE,
    )


@app.route("/app-servidor/api/recuperar-senha/validar-dados", methods=["POST"])
def app_servidor_api_rec_validar_dados():
    client_ip = obter_ip_cliente()
    rate_key = f"app_srv_rec:{client_ip}"
    limited, retry_after = security.login_rate_limiter.is_limited(
        rate_key, max_attempts=12, window_seconds=300
    )
    if limited:
        return jsonify({
            "success": False,
            "code": "RATE_LIMIT",
            "message": f"Muitas tentativas de recuperação. Aguarde {retry_after} segundos.",
        }), 429

    data = request.get_json(silent=True) or {}
    cpf_raw = (data.get("cpf") or "").strip()
    data_nasc = (data.get("data_nasc") or "").strip()
    confirmacao_extra = (data.get("confirmacao_extra") or "").strip()

    func_found = _buscar_funcionario_por_cpf(cpf_raw)
    elegivel, codigo, msg = app_servidor_service.verificar_elegibilidade_servidor(func_found)
    if not elegivel:
        security.login_rate_limiter.register_failure(rate_key)
        return jsonify({"success": False, "code": codigo, "message": msg}), 400

    conta = ServidorContaApp.query.filter_by(funcionario_id=func_found.id).first()
    if not conta or not conta.primeiro_acesso_concluido:
        return jsonify({
            "success": False,
            "code": "NAO_ATIVADO",
            "message": "Você ainda não concluiu seu Primeiro Acesso no SERVIDOR 360. Utilize a opção 'Primeiro Acesso' para criar sua senha inicial.",
        }), 400

    if not conta.ativo:
        return jsonify({
            "success": False,
            "code": "CONTA_SUSPENSA",
            "message": "Sua conta no aplicativo foi suspensa pelo RH. Procure sua secretaria.",
        }), 403

    ok_dados, msg_dados = app_servidor_service.conferir_dados_primeiro_acesso(
        func_found, data_nasc, confirmacao_extra
    )
    if not ok_dados:
        security.login_rate_limiter.register_failure(rate_key)
        return jsonify({"success": False, "code": "DADOS_NAO_CONFEREM", "message": msg_dados}), 400

    _, fonte_foto = app_servidor_service.extrair_foto_referencia(func_found)
    if not fonte_foto:
        return jsonify({
            "success": False,
            "code": "SEM_FOTO",
            "message": "Seu cadastro não possui foto no RH para validação facial. Procure o RH da sua secretaria.",
        }), 400

    token = secrets.token_urlsafe(32)
    session["app_recuperacao"] = {
        "token": token,
        "funcionario_id": func_found.id,
        "fonte_foto": fonte_foto,
        "facial_ok": False,
        "exp": datetime.utcnow().timestamp() + app_servidor_service.ONBOARDING_TTL_SECONDS,
    }
    session.modified = True

    return jsonify({
        "success": True,
        "recovery_token": token,
        "nome_completo": func_found.nome,
        "cpf_mascarado": app_servidor_service.mascarar_cpf(func_found.cpf),
        "secretaria": func_found.secretaria.nome if func_found.secretaria else "Prefeitura Municipal",
        "cargo": func_found.funcao.nome if func_found.funcao else (func_found.lotacao or "Servidor Municipal"),
        "fonte_foto": "Foto 3x4 do RH" if fonte_foto == "foto_3x4" else "Biometria do RH",
    })


@app.route("/app-servidor/api/recuperar-senha/foto-referencia")
def app_servidor_api_rec_foto_referencia():
    rec = session.get("app_recuperacao") or {}
    token_q = (request.args.get("token") or "").strip()
    if (
        not rec
        or not token_q
        or not hmac.compare_digest(str(rec.get("token", "")), token_q)
        or datetime.utcnow().timestamp() > float(rec.get("exp") or 0)
    ):
        return jsonify({"success": False, "message": "Sessão de recuperação expirada. Recomece pela etapa 1."}), 401

    func_obj = db.session.get(Funcionario, int(rec["funcionario_id"]))
    elegivel, codigo, msg = app_servidor_service.verificar_elegibilidade_servidor(func_obj)
    if not elegivel:
        return jsonify({"success": False, "code": codigo, "message": msg}), 400

    foto_uri, fonte = app_servidor_service.extrair_foto_referencia(func_obj)
    if not foto_uri:
        return jsonify({"success": False, "code": "SEM_FOTO", "message": "Foto de referência ausente no RH."}), 400

    resp = jsonify({"success": True, "foto_data_uri": foto_uri, "fonte": fonte})
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    resp.headers["Pragma"] = "no-cache"
    return resp


@app.route("/app-servidor/api/recuperar-senha/confirmar-facial", methods=["POST"])
def app_servidor_api_rec_confirmar_facial():
    import hashlib

    rec = session.get("app_recuperacao") or {}
    data = request.get_json(silent=True) or {}
    token_body = (data.get("recovery_token") or "").strip()

    if (
        not rec
        or not token_body
        or not hmac.compare_digest(str(rec.get("token", "")), token_body)
        or datetime.utcnow().timestamp() > float(rec.get("exp") or 0)
    ):
        return jsonify({"success": False, "message": "Sessão de recuperação expirada. Inicie novamente."}), 401

    try:
        facial_distancia = float(data.get("facial_distancia"))
    except (TypeError, ValueError):
        facial_distancia = 9.9
    try:
        frames_validos = int(data.get("frames_validos") or 0)
    except (TypeError, ValueError):
        frames_validos = 0

    if (
        not bool(data.get("facial_confirmado"))
        or frames_validos < 2
        or facial_distancia < 0.0
        or facial_distancia > app_servidor_service.FACIAL_MAX_DISTANCE
    ):
        return jsonify({
            "success": False,
            "message": "Reconhecimento facial insuficiente para liberar a troca de senha. Tente novamente em local iluminado.",
        }), 400

    selfie_b64 = app_servidor_service.validar_selfie_b64(data.get("selfie_b64"))
    if not selfie_b64:
        return jsonify({"success": False, "message": "Selfie de auditoria facial não recebida. Refaça a captura."}), 400

    score = app_servidor_service.calcular_score_similaridade(facial_distancia)
    rec["facial_ok"] = True
    rec["facial_distancia"] = round(facial_distancia, 4)
    rec["facial_score"] = score
    rec["selfie_sha256"] = hashlib.sha256(selfie_b64.encode("utf-8")).hexdigest()
    session["app_recuperacao"] = rec
    session.modified = True

    return jsonify({
        "success": True,
        "score": score,
        "message": f"Identidade facial confirmada ({score}%)! Agora defina sua nova senha.",
    })


@app.route("/app-servidor/api/recuperar-senha/redefinir", methods=["POST"])
def app_servidor_api_rec_redefinir():
    import hashlib

    rec = session.get("app_recuperacao") or {}
    data = request.get_json(silent=True) or {}
    token_body = (data.get("recovery_token") or "").strip()

    if (
        not rec
        or not token_body
        or not hmac.compare_digest(str(rec.get("token", "")), token_body)
        or datetime.utcnow().timestamp() > float(rec.get("exp") or 0)
    ):
        return jsonify({"success": False, "message": "Sessão de recuperação expirada. Inicie novamente."}), 401

    if not rec.get("facial_ok"):
        return jsonify({
            "success": False,
            "message": "A confirmação por reconhecimento facial é obrigatória antes de redefinir a senha.",
        }), 403

    func_obj = db.session.get(Funcionario, int(rec["funcionario_id"]))
    elegivel, codigo, msg = app_servidor_service.verificar_elegibilidade_servidor(func_obj)
    if not elegivel:
        return jsonify({"success": False, "code": codigo, "message": msg}), 400

    conta = ServidorContaApp.query.filter_by(funcionario_id=func_obj.id).first()
    if not conta or not conta.primeiro_acesso_concluido or not conta.ativo:
        return jsonify({"success": False, "message": "Conta não habilitada para recuperação."}), 400

    senha = str(data.get("senha") or "")
    senha_conf = str(data.get("senha_confirmacao") or "")
    if senha != senha_conf:
        return jsonify({"success": False, "message": "As senhas digitadas não conferem."}), 400

    ok_senha, msg_senha = security.validate_password_strength(senha)
    if not ok_senha:
        return jsonify({"success": False, "message": msg_senha}), 400

    selfie_b64 = app_servidor_service.validar_selfie_b64(data.get("selfie_b64"))
    expected_sha = rec.get("selfie_sha256") or ""
    if not selfie_b64 or not hmac.compare_digest(
        hashlib.sha256(selfie_b64.encode("utf-8")).hexdigest(), expected_sha
    ):
        return jsonify({"success": False, "message": "Integridade da prova facial inválida. Refaça a etapa facial."}), 400

    agora = datetime.utcnow()
    client_ip = obter_ip_cliente()
    ua = (request.headers.get("User-Agent") or "")[:250]
    score = float(rec.get("facial_score") or 0.0)
    dist = float(rec.get("facial_distancia") or 0.0)

    conta.set_password(senha)
    conta.tentativas_falhas = 0
    conta.bloqueado_ate = None
    conta.facial_verificado = True
    conta.facial_score = score
    conta.facial_distancia = dist
    conta.facial_selfie_b64 = selfie_b64
    conta.ultimo_login_em = agora
    conta.ultimo_login_ip = client_ip
    conta.ultimo_user_agent = ua
    db.session.commit()

    try:
        db.session.add(
            LogAuditoria(
                usuario_id=None,
                secretaria_id=func_obj.secretaria_id,
                nivel="WARNING",
                acao="APP_SERVIDOR_SENHA_RECUPERADA_FACIAL",
                alvo=f"Senha redefinida via biometria facial para {func_obj.nome} (CPF {app_servidor_service.mascarar_cpf(func_obj.cpf)}) — Similaridade {score}%",
                tabela_afetada="servidor_conta_app",
                registro_id=conta.id,
                ip_origem=client_ip,
                user_agent=ua,
                rota_acessada=request.path,
            )
        )
        db.session.commit()
    except Exception:
        db.session.rollback()

    session.pop("app_recuperacao", None)
    session["app_servidor_id"] = func_obj.id
    session["servidor_id"] = func_obj.id
    session["servidor_nome"] = func_obj.nome
    session["servidor_cpf"] = func_obj.cpf
    session.permanent = True

    return jsonify({
        "success": True,
        "message": "Senha redefinida com sucesso via reconhecimento facial!",
        "redirect": url_for("app_servidor_inicio"),
    })


@app.route("/app-servidor/primeiro-acesso")
def app_servidor_primeiro_acesso():
    func_obj, _ = _obter_servidor_app_autenticado()
    if func_obj:
        return redirect(url_for("app_servidor_inicio"))
    mun = _obter_municipio_app()
    return render_template(
        "app_servidor_primeiro_acesso.html",
        municipio=mun,
        facial_max_distance=app_servidor_service.FACIAL_MAX_DISTANCE,
    )


@app.route("/app-servidor/api/primeiro-acesso/validar-dados", methods=["POST"])
def app_servidor_api_validar_dados():
    client_ip = obter_ip_cliente()
    rate_key = f"app_srv_onboard:{client_ip}"
    limited, retry_after = security.login_rate_limiter.is_limited(
        rate_key, max_attempts=15, window_seconds=300
    )
    if limited:
        return jsonify({
            "success": False,
            "code": "RATE_LIMIT",
            "message": f"Muitas tentativas. Aguarde {retry_after} segundos para tentar novamente.",
        }), 429

    data = request.get_json(silent=True) or {}
    cpf_raw = (data.get("cpf") or "").strip()
    data_nasc = (data.get("data_nasc") or "").strip()
    confirmacao_extra = (data.get("confirmacao_extra") or "").strip()

    func_found = _buscar_funcionario_por_cpf(cpf_raw)
    elegivel, codigo, msg = app_servidor_service.verificar_elegibilidade_servidor(func_found)
    if not elegivel:
        security.login_rate_limiter.register_failure(rate_key)
        return jsonify({"success": False, "code": codigo, "message": msg}), 400

    conta_existente = ServidorContaApp.query.filter_by(funcionario_id=func_found.id).first()
    if conta_existente and conta_existente.primeiro_acesso_concluido:
        return jsonify({
            "success": False,
            "code": "JA_ATIVADO",
            "message": "Seu primeiro acesso já foi concluído anteriormente. Use 'Entrar no Aplicativo' ou 'Esqueci minha senha' para recuperar sua senha via reconhecimento facial.",
        }), 400

    ok_dados, msg_dados = app_servidor_service.conferir_dados_primeiro_acesso(
        func_found, data_nasc, confirmacao_extra
    )
    if not ok_dados:
        security.login_rate_limiter.register_failure(rate_key)
        return jsonify({"success": False, "code": "DADOS_NAO_CONFEREM", "message": msg_dados}), 400

    _, fonte_foto = app_servidor_service.extrair_foto_referencia(func_found)
    if not fonte_foto:
        return jsonify({
            "success": False,
            "code": "SEM_FOTO",
            "message": "Seu cadastro não possui foto no RH. Procure o RH para cadastrar sua foto 3x4 e liberar o aplicativo.",
        }), 400

    token = secrets.token_urlsafe(32)
    session["app_onboarding"] = {
        "token": token,
        "funcionario_id": func_found.id,
        "fonte_foto": fonte_foto,
        "exp": datetime.utcnow().timestamp() + app_servidor_service.ONBOARDING_TTL_SECONDS,
    }
    session.modified = True

    primeiro_nome = (func_found.nome or "Servidor").strip().split(" ")[0].title()
    return jsonify({
        "success": True,
        "onboarding_token": token,
        "nome_curto": primeiro_nome,
        "nome_completo": func_found.nome,
        "cpf_mascarado": app_servidor_service.mascarar_cpf(func_found.cpf),
        "secretaria": func_found.secretaria.nome if func_found.secretaria else "Prefeitura Municipal",
        "cargo": func_found.funcao.nome if func_found.funcao else (func_found.lotacao or "Servidor Municipal"),
        "fonte_foto": "Foto 3x4 do RH" if fonte_foto == "foto_3x4" else "Biometria do RH",
    })


@app.route("/app-servidor/api/primeiro-acesso/foto-referencia")
def app_servidor_api_foto_referencia():
    ob = session.get("app_onboarding") or {}
    token_q = (request.args.get("token") or "").strip()
    if (
        not ob
        or not token_q
        or not hmac.compare_digest(str(ob.get("token", "")), token_q)
        or datetime.utcnow().timestamp() > float(ob.get("exp") or 0)
    ):
        return jsonify({"success": False, "message": "Sessão de primeiro acesso expirada. Recomece a etapa 1."}), 401

    func_obj = db.session.get(Funcionario, int(ob["funcionario_id"]))
    elegivel, codigo, msg = app_servidor_service.verificar_elegibilidade_servidor(func_obj)
    if not elegivel:
        return jsonify({"success": False, "code": codigo, "message": msg}), 400

    foto_uri, fonte = app_servidor_service.extrair_foto_referencia(func_obj)
    if not foto_uri:
        return jsonify({"success": False, "code": "SEM_FOTO", "message": "Foto de referência ausente no RH."}), 400

    resp = jsonify({"success": True, "foto_data_uri": foto_uri, "fonte": fonte})
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    resp.headers["Pragma"] = "no-cache"
    return resp


@app.route("/app-servidor/api/primeiro-acesso/concluir", methods=["POST"])
def app_servidor_api_concluir_primeiro_acesso():
    ob = session.get("app_onboarding") or {}
    data = request.get_json(silent=True) or {}
    token_body = (data.get("onboarding_token") or "").strip()

    if (
        not ob
        or not token_body
        or not hmac.compare_digest(str(ob.get("token", "")), token_body)
        or datetime.utcnow().timestamp() > float(ob.get("exp") or 0)
    ):
        return jsonify({"success": False, "message": "Sessão de cadastro expirada. Inicie novamente."}), 401

    func_obj = db.session.get(Funcionario, int(ob["funcionario_id"]))
    elegivel, codigo, msg = app_servidor_service.verificar_elegibilidade_servidor(func_obj)
    if not elegivel:
        return jsonify({"success": False, "code": codigo, "message": msg}), 400

    senha = str(data.get("senha") or "")
    senha_conf = str(data.get("senha_confirmacao") or "")
    termo_aceito = bool(data.get("termo_aceito"))
    facial_confirmado = bool(data.get("facial_confirmado"))
    try:
        facial_distancia = float(data.get("facial_distancia"))
    except (TypeError, ValueError):
        facial_distancia = 9.9
    try:
        frames_validos = int(data.get("frames_validos") or 0)
    except (TypeError, ValueError):
        frames_validos = 0

    if not termo_aceito:
        return jsonify({"success": False, "message": "É necessário aceitar o Termo de Uso e Privacidade (LGPD)."}), 400

    if senha != senha_conf:
        return jsonify({"success": False, "message": "As senhas digitadas não conferem."}), 400

    ok_senha, msg_senha = security.validate_password_strength(senha)
    if not ok_senha:
        return jsonify({"success": False, "message": msg_senha}), 400

    if (
        not facial_confirmado
        or frames_validos < 2
        or facial_distancia < 0.0
        or facial_distancia > app_servidor_service.FACIAL_MAX_DISTANCE
    ):
        return jsonify({
            "success": False,
            "message": "O reconhecimento facial ainda não atingiu a confirmação mínima necessária. Posicione seu rosto em ambiente iluminado e tente novamente.",
        }), 400

    selfie_b64 = app_servidor_service.validar_selfie_b64(data.get("selfie_b64"))
    if not selfie_b64:
        return jsonify({"success": False, "message": "Selfie de auditoria facial não recebida. Refaça a captura."}), 400

    agora = datetime.utcnow()
    score = app_servidor_service.calcular_score_similaridade(facial_distancia)
    client_ip = obter_ip_cliente()
    ua = (request.headers.get("User-Agent") or "")[:250]

    conta = ServidorContaApp.query.filter_by(funcionario_id=func_obj.id).first()
    if not conta:
        conta = ServidorContaApp(
            funcionario_id=func_obj.id,
            municipio_id=func_obj.municipio_id or (func_obj.secretaria.municipio_id if func_obj.secretaria else None),
        )
        db.session.add(conta)

    conta.set_password(senha)
    conta.ativo = True
    conta.primeiro_acesso_concluido = True
    conta.primeiro_acesso_em = agora
    conta.facial_verificado = True
    conta.facial_score = score
    conta.facial_distancia = round(facial_distancia, 4)
    conta.facial_fonte_referencia = ob.get("fonte_foto") or "foto_3x4"
    conta.facial_selfie_b64 = selfie_b64
    conta.termo_lgpd_aceito_em = agora
    conta.ultimo_login_em = agora
    conta.ultimo_login_ip = client_ip
    conta.ultimo_user_agent = ua
    conta.tentativas_falhas = 0
    conta.bloqueado_ate = None
    db.session.commit()

    # Log de auditoria da ativação facial
    try:
        log = LogAuditoria(
            usuario_id=None,
            secretaria_id=func_obj.secretaria_id,
            nivel="INFO",
            acao="APP_SERVIDOR_ATIVADO_FACIAL",
            alvo=f"{func_obj.nome} (CPF {app_servidor_service.mascarar_cpf(func_obj.cpf)}) — Similaridade {score}%",
            tabela_afetada="servidor_conta_app",
            registro_id=conta.id,
            ip_origem=client_ip,
            user_agent=ua,
            rota_acessada=request.path,
        )
        db.session.add(log)
        db.session.commit()
    except Exception:
        db.session.rollback()

    session.pop("app_onboarding", None)
    session["app_servidor_id"] = func_obj.id
    session["servidor_id"] = func_obj.id
    session["servidor_nome"] = func_obj.nome
    session["servidor_cpf"] = func_obj.cpf
    session.permanent = True

    return jsonify({
        "success": True,
        "score": score,
        "message": f"Identidade facial confirmada ({score}%)! Seu acesso ao SERVIDOR 360 foi ativado.",
        "redirect": url_for("app_servidor_inicio"),
    })


@app.route("/app-servidor/inicio")
def app_servidor_inicio():
    func_obj, conta = _obter_servidor_app_autenticado()
    if not func_obj:
        return redirect(url_for("app_servidor_acesso"))

    mun = _obter_municipio_app(func_obj)
    foto_uri, _ = app_servidor_service.extrair_foto_referencia(func_obj)
    contratos_assinados_qtd = ContratoGerado.query.filter_by(
        funcionario_id=func_obj.id, status_assinatura="ASSINADO_ELETRONICAMENTE"
    ).count()
    contratos_total_qtd = ContratoGerado.query.filter_by(funcionario_id=func_obj.id).count()
    contrato_assinado_recente = (
        ContratoGerado.query.filter_by(
            funcionario_id=func_obj.id, status_assinatura="ASSINADO_ELETRONICAMENTE"
        )
        .order_by(ContratoGerado.data_geracao.desc())
        .first()
    )
    solicitacoes_pendentes_qtd = SolicitacaoAlteracaoCadastral.query.filter_by(
        funcionario_id=func_obj.id, status="PENDENTE"
    ).count()
    atestados_pendentes_qtd = JustificativaFalta.query.filter_by(
        funcionario_id=func_obj.id, status="PENDENTE"
    ).count()
    ged_qtd = DocumentoServidor.query.filter_by(funcionario_id=func_obj.id).count()

    ultimas_solicitacoes = (
        SolicitacaoAlteracaoCadastral.query.filter_by(funcionario_id=func_obj.id)
        .order_by(SolicitacaoAlteracaoCadastral.data_solicitacao.desc())
        .limit(2)
        .all()
    )
    ultimos_atestados = (
        JustificativaFalta.query.filter_by(funcionario_id=func_obj.id)
        .order_by(JustificativaFalta.data_solicitacao.desc())
        .limit(2)
        .all()
    )

    url_validar = url_for("validar_documento", codigo=func_obj.token_validacao, _external=True)
    qr_carteira = app_servidor_service.gerar_qr_code_data_uri(url_validar)
    completude = app_servidor_service.calcular_completude_cadastral(func_obj)

    # Resumo da Folha de Ponto do mês atual
    ano_atual, mes_atual = app_servidor_service.resolver_mes_referencia(None)
    regs_mes = (
        RegistroPonto.query.filter(
            RegistroPonto.funcionario_id == func_obj.id,
            func.extract("year", RegistroPonto.data_hora) == ano_atual,
            func.extract("month", RegistroPonto.data_hora) == mes_atual,
        )
        .order_by(RegistroPonto.data_hora.asc())
        .all()
    )
    justs_all = (
        JustificativaFalta.query.filter_by(funcionario_id=func_obj.id)
        .order_by(JustificativaFalta.data_solicitacao.desc())
        .all()
    )
    folha_atual = app_servidor_service.montar_folha_ponto_mensal(
        ano_atual, mes_atual, regs_mes, justs_all
    )
    notificacoes_nao_lidas = NotificacaoServidor.query.filter_by(
        funcionario_id=func_obj.id, lida=False
    ).count()
    passkeys_ativos = (
        ServidorPasskey.query.filter_by(funcionario_id=func_obj.id, ativo=True)
        .order_by(ServidorPasskey.criado_em.desc())
        .all()
    )
    push_subscriptions_qtd = ServidorPushSubscription.query.filter_by(
        funcionario_id=func_obj.id, ativo=True
    ).count()

    return render_template(
        "app_servidor_home.html",
        active_tab="inicio",
        funcionario=func_obj,
        conta=conta,
        municipio=mun,
        saudacao=app_servidor_service.saudacao_horario(),
        foto_uri=foto_uri,
        cpf_formatado=app_servidor_service.formatar_cpf(func_obj.cpf),
        contratos_assinados_qtd=contratos_assinados_qtd,
        contratos_total_qtd=contratos_total_qtd,
        contrato_assinado_recente=contrato_assinado_recente,
        solicitacoes_pendentes_qtd=solicitacoes_pendentes_qtd,
        atestados_pendentes_qtd=atestados_pendentes_qtd,
        ged_qtd=ged_qtd,
        ultimas_solicitacoes=ultimas_solicitacoes,
        ultimos_atestados=ultimos_atestados,
        completude=completude,
        folha_atual=folha_atual,
        notificacoes_nao_lidas=notificacoes_nao_lidas,
        passkeys_ativos=passkeys_ativos,
        push_subscriptions_qtd=push_subscriptions_qtd,
        qr_carteira=qr_carteira,
        url_validar=url_validar,
    )


@app.route("/app-servidor/ponto")
def app_servidor_ponto():
    func_obj, conta = _obter_servidor_app_autenticado()
    if not func_obj:
        return redirect(url_for("app_servidor_acesso"))

    mun = _obter_municipio_app(func_obj)
    ano, mes = app_servidor_service.resolver_mes_referencia(request.args.get("mes"))
    registros = (
        RegistroPonto.query.filter(
            RegistroPonto.funcionario_id == func_obj.id,
            func.extract("year", RegistroPonto.data_hora) == ano,
            func.extract("month", RegistroPonto.data_hora) == mes,
        )
        .order_by(RegistroPonto.data_hora.asc())
        .all()
    )
    justificativas = (
        JustificativaFalta.query.filter_by(funcionario_id=func_obj.id)
        .order_by(JustificativaFalta.data_solicitacao.desc())
        .all()
    )
    folha = app_servidor_service.montar_folha_ponto_mensal(ano, mes, registros, justificativas)

    return render_template(
        "app_servidor_ponto.html",
        active_tab="ponto",
        funcionario=func_obj,
        conta=conta,
        municipio=mun,
        folha=folha,
        justificativas=justificativas[:20],
        tipos_justificativa=app_servidor_service.TIPOS_JUSTIFICATIVA_PONTO,
    )


@app.route("/app-servidor/ponto/justificar", methods=["POST"])
def app_servidor_ponto_justificar():
    func_obj, _ = _obter_servidor_app_autenticado()
    if not func_obj:
        return redirect(url_for("app_servidor_acesso"))

    data_falta_str = (request.form.get("data_falta") or "").strip()
    mes_retorno = (request.form.get("mes_retorno") or "").strip()
    tipo_just = (request.form.get("tipo_justificativa") or "").strip()
    motivo_detalhe = (request.form.get("motivo_ausencia") or "").strip()
    dias_str = (request.form.get("dias_solicitados") or "1").strip()

    redirect_url = url_for("app_servidor_ponto", mes=mes_retorno) if mes_retorno else url_for("app_servidor_ponto")

    if not data_falta_str:
        flash("Selecione o dia da falta que deseja justificar.", "error")
        return redirect(redirect_url)

    try:
        dt_falta = datetime.strptime(data_falta_str, "%Y-%m-%d").date()
    except ValueError:
        flash("Data da falta inválida.", "error")
        return redirect(redirect_url)

    hoje_br = app_servidor_service.now_br().date()
    if dt_falta > hoje_br:
        flash("Não é possível justificar uma data futura.", "warning")
        return redirect(redirect_url)

    try:
        dias_req = max(1, min(365, int(dias_str)))
    except ValueError:
        dias_req = 1

    if not motivo_detalhe or len(motivo_detalhe) < 5:
        flash("Descreva brevemente o motivo da falta (mínimo 5 caracteres).", "error")
        return redirect(redirect_url)

    # Comprovante OBRIGATÓRIO para justificativa comprovada na Folha de Ponto
    file = request.files.get("anexo")
    if not file or not file.filename:
        flash("Anexe um comprovante (foto ou PDF do atestado/declaração) para enviar a justificativa ao RH.", "error")
        return redirect(redirect_url)

    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    if ext not in app_servidor_service.ALLOWED_ANEXO_EXTS:
        flash("Formato de comprovante não permitido. Envie apenas PDF, JPG, PNG ou WEBP.", "error")
        return redirect(redirect_url)

    file_bytes = file.read()
    if not file_bytes:
        flash("O arquivo enviado está vazio. Selecione um comprovante válido.", "error")
        return redirect(redirect_url)
    if len(file_bytes) > 5 * 1024 * 1024:
        flash("O comprovante ultrapassa o limite máximo de 5 MB.", "error")
        return redirect(redirect_url)

    anexo_b64 = base64.b64encode(file_bytes).decode("utf-8")
    ocr_res = {"crm": None, "cid": None, "dias": None}
    try:
        ocr_res = extrair_dados_ocr_atestado(file_bytes, file.filename)
    except Exception:
        ocr_res = {"crm": None, "cid": None, "dias": None}

    motivo_completo = f"[{tipo_just}] {motivo_detalhe}" if tipo_just else motivo_detalhe
    ano_proto = app_servidor_service.now_br().year
    protocolo = f"JUST-{ano_proto}-{str(uuid.uuid4().hex[:6]).upper()}"

    just = JustificativaFalta(
        protocolo=protocolo,
        funcionario_id=func_obj.id,
        secretaria_id=func_obj.secretaria_id,
        motivo_ausencia=motivo_completo[:1500],
        data_inicio_afastamento=dt_falta,
        dias_solicitados=dias_req,
        anexo_base64=anexo_b64,
        extensao_anexo=ext,
        crm_medico_ocr=ocr_res.get("crm"),
        cid_ocr=ocr_res.get("cid"),
        dias_atestado_ocr=ocr_res.get("dias"),
        status="PENDENTE",
    )
    db.session.add(just)
    db.session.commit()

    flash(
        f"Justificativa comprovada enviada ao RH para {dt_falta.strftime('%d/%m/%Y')}! Protocolo: {protocolo}.",
        "success",
    )
    return redirect(url_for("app_servidor_ponto", mes=dt_falta.strftime("%Y-%m")))


@app.route("/app-servidor/ponto/pdf")
def app_servidor_ponto_pdf():
    func_obj, _ = _obter_servidor_app_autenticado()
    if not func_obj:
        return redirect(url_for("app_servidor_acesso"))

    mun = _obter_municipio_app(func_obj)
    ano, mes = app_servidor_service.resolver_mes_referencia(request.args.get("mes"))
    registros = (
        RegistroPonto.query.filter(
            RegistroPonto.funcionario_id == func_obj.id,
            func.extract("year", RegistroPonto.data_hora) == ano,
            func.extract("month", RegistroPonto.data_hora) == mes,
        )
        .order_by(RegistroPonto.data_hora.asc())
        .all()
    )
    justificativas = (
        JustificativaFalta.query.filter_by(funcionario_id=func_obj.id)
        .order_by(JustificativaFalta.data_solicitacao.desc())
        .all()
    )
    folha = app_servidor_service.montar_folha_ponto_mensal(ano, mes, registros, justificativas)
    url_validar = url_for("validar_documento", codigo=func_obj.token_validacao, _external=True)
    logo_path = os.path.join(app.root_path, "static", "logo.png")

    pdf_bytes = app_servidor_service.gerar_pdf_folha_ponto_servidor(
        funcionario=func_obj,
        folha=folha,
        municipio=mun,
        url_validar=url_validar,
        logo_path=logo_path if os.path.exists(logo_path) else None,
    )
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"SERVIDOR360_Folha_Ponto_{folha['mes_ref']}.pdf",
    )


@app.route("/app-servidor/dados")
def app_servidor_dados():
    func_obj, conta = _obter_servidor_app_autenticado()
    if not func_obj:
        return redirect(url_for("app_servidor_acesso"))

    mun = _obter_municipio_app(func_obj)
    foto_uri, _ = app_servidor_service.extrair_foto_referencia(func_obj)
    documentos_ged = (
        DocumentoServidor.query.filter_by(funcionario_id=func_obj.id)
        .order_by(DocumentoServidor.data_upload.desc())
        .all()
    )
    historico_exercicios = (
        HistoricoVinculoExercicio.query.filter_by(funcionario_id=func_obj.id)
        .order_by(HistoricoVinculoExercicio.ano_exercicio.desc(), HistoricoVinculoExercicio.id.desc())
        .all()
    )
    historico_movimentacao = (
        HistoricoLotacao.query.filter_by(funcionario_id=func_obj.id)
        .order_by(HistoricoLotacao.data_mudanca.desc())
        .all()
    )
    completude = app_servidor_service.calcular_completude_cadastral(func_obj)
    idade = app_servidor_service.calcular_idade(func_obj.data_nasc)
    url_validar = url_for("validar_documento", codigo=func_obj.token_validacao, _external=True)

    return render_template(
        "app_servidor_dados.html",
        active_tab="dados",
        funcionario=func_obj,
        conta=conta,
        municipio=mun,
        foto_uri=foto_uri,
        documentos_ged=documentos_ged,
        historico_exercicios=historico_exercicios,
        historico_movimentacao=historico_movimentacao,
        completude=completude,
        idade=idade,
        url_validar=url_validar,
        cpf_formatado=app_servidor_service.formatar_cpf(func_obj.cpf),
        conta_mascarada=app_servidor_service.mascarar_valor_sensivel(func_obj.conta, 3),
        agencia_mascarada=app_servidor_service.mascarar_valor_sensivel(func_obj.agencia, 2),
        remuneracao_fmt=func_obj.remuneracao or app_servidor_service._fmt_moeda(func_obj.remuneracao_valor),
        gratificacao_fmt=app_servidor_service._fmt_moeda(func_obj.gratificacao_valor),
    )


@app.route("/app-servidor/dados/pdf")
def app_servidor_dados_pdf():
    func_obj, _ = _obter_servidor_app_autenticado()
    if not func_obj:
        return redirect(url_for("app_servidor_acesso"))

    mun = _obter_municipio_app(func_obj)
    documentos_ged = (
        DocumentoServidor.query.filter_by(funcionario_id=func_obj.id)
        .order_by(DocumentoServidor.data_upload.desc())
        .all()
    )
    historico_exercicios = (
        HistoricoVinculoExercicio.query.filter_by(funcionario_id=func_obj.id)
        .order_by(HistoricoVinculoExercicio.ano_exercicio.desc(), HistoricoVinculoExercicio.id.desc())
        .all()
    )
    historico_movimentacao = (
        HistoricoLotacao.query.filter_by(funcionario_id=func_obj.id)
        .order_by(HistoricoLotacao.data_mudanca.desc())
        .all()
    )
    url_validar = url_for("validar_documento", codigo=func_obj.token_validacao, _external=True)
    logo_path = os.path.join(app.root_path, "static", "logo.png")

    pdf_bytes = app_servidor_service.gerar_pdf_documentacao_servidor(
        funcionario=func_obj,
        municipio=mun,
        documentos_ged=documentos_ged,
        historico_exercicios=historico_exercicios,
        historico_movimentacao=historico_movimentacao,
        url_validar=url_validar,
        logo_path=logo_path if os.path.exists(logo_path) else None,
    )

    nome_slug = re.sub(r"[^A-Za-z0-9]+", "_", (func_obj.nome or "servidor").strip()).strip("_")[:40]
    filename = f"SERVIDOR360_Documentacao_{nome_slug}.pdf"
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename,
    )


@app.route("/app-servidor/ged/<int:doc_id>/download")
def app_servidor_ged_download(doc_id):
    func_obj, _ = _obter_servidor_app_autenticado()
    if not func_obj:
        return redirect(url_for("app_servidor_acesso"))

    doc = DocumentoServidor.query.get_or_404(doc_id)
    if doc.funcionario_id != func_obj.id:
        abort(403)

    raw = base64.b64decode(doc.conteudo_b64)
    return send_file(
        io.BytesIO(raw),
        mimetype=doc.mime_type or "application/pdf",
        as_attachment=True,
        download_name=doc.nome_arquivo or f"documento_{doc.id}.pdf",
    )


@app.route("/app-servidor/contratos")
def app_servidor_contratos():
    func_obj, conta = _obter_servidor_app_autenticado()
    if not func_obj:
        return redirect(url_for("app_servidor_acesso"))

    mun = _obter_municipio_app(func_obj)
    contratos = (
        ContratoGerado.query.filter_by(funcionario_id=func_obj.id)
        .order_by(ContratoGerado.data_geracao.desc())
        .all()
    )

    itens_contrato = []
    for c in contratos:
        ass = (
            AssinaturaContrato.query.filter_by(contrato_id=c.id, status="ASSINADO")
            .order_by(AssinaturaContrato.id.desc())
            .first()
        )
        arq_assinado = None
        arq_evidencias = None
        if ass:
            for a in ass.arquivos:
                if a.tipo_arquivo == "CONTRATO_ASSINADO_PDF":
                    arq_assinado = a
                elif a.tipo_arquivo == "RELATORIO_EVIDENCIAS_PDF":
                    arq_evidencias = a
        codigo_val = (ass.codigo_validacao if ass else None) or c.codigo_validacao
        qr_val = (
            app_servidor_service.gerar_qr_code_data_uri(
                url_for("validar_documento", codigo=codigo_val, _external=True)
            )
            if codigo_val
            else None
        )
        itens_contrato.append({
            "contrato": c,
            "assinatura": ass,
            "tem_pdf_assinado": bool(arq_assinado),
            "tem_evidencias": bool(arq_evidencias),
            "codigo_validacao": codigo_val,
            "qr_val": qr_val,
        })

    return render_template(
        "app_servidor_contratos.html",
        active_tab="contratos",
        funcionario=func_obj,
        conta=conta,
        municipio=mun,
        itens_contrato=itens_contrato,
    )


@app.route("/app-servidor/contratos/<int:contrato_id>/arquivo/<tipo>")
def app_servidor_contrato_download(contrato_id, tipo):
    func_obj, _ = _obter_servidor_app_autenticado()
    if not func_obj:
        return redirect(url_for("app_servidor_acesso"))

    contrato = ContratoGerado.query.get_or_404(contrato_id)
    if contrato.funcionario_id != func_obj.id:
        abort(403)

    tipo_map = {
        "assinado": "CONTRATO_ASSINADO_PDF",
        "evidencias": "RELATORIO_EVIDENCIAS_PDF",
    }
    tipo_db = tipo_map.get((tipo or "").lower())
    if not tipo_db:
        abort(404)

    ass = (
        AssinaturaContrato.query.filter_by(contrato_id=contrato.id, status="ASSINADO")
        .order_by(AssinaturaContrato.id.desc())
        .first()
    )
    if not ass:
        flash("Este contrato ainda não possui assinatura eletrônica concluída.", "warning")
        return redirect(url_for("app_servidor_contratos"))

    arq = (
        AssinaturaDocumentoArquivo.query.filter_by(assinatura_id=ass.id, tipo_arquivo=tipo_db)
        .order_by(AssinaturaDocumentoArquivo.id.desc())
        .first()
    )
    if not arq or not arq.conteudo_b64:
        flash("Arquivo PDF ainda não disponível para este contrato.", "warning")
        return redirect(url_for("app_servidor_contratos"))

    raw = base64.b64decode(arq.conteudo_b64)
    return send_file(
        io.BytesIO(raw),
        mimetype=arq.mime_type or "application/pdf",
        as_attachment=True,
        download_name=arq.nome_arquivo or f"contrato_{contrato.id}_{tipo}.pdf",
    )


@app.route("/app-servidor/solicitacoes", methods=["GET"])
def app_servidor_solicitacoes():
    func_obj, conta = _obter_servidor_app_autenticado()
    if not func_obj:
        return redirect(url_for("app_servidor_acesso"))

    mun = _obter_municipio_app(func_obj)
    solicitacoes_raw = (
        SolicitacaoAlteracaoCadastral.query.filter_by(funcionario_id=func_obj.id)
        .order_by(SolicitacaoAlteracaoCadastral.data_solicitacao.desc())
        .all()
    )
    solicitacoes = [
        {
            "obj": s,
            "categoria_label": app_servidor_service.CATEGORIAS_ALTERACAO.get(s.categoria, {}).get("label", s.categoria),
            "itens": app_servidor_service.formatar_diff_solicitacao(s.dados_anteriores_json, s.dados_solicitados_json),
        }
        for s in solicitacoes_raw
    ]

    valores_atuais = {}
    for fname in app_servidor_service.FIELD_META:
        val = getattr(func_obj, fname, None)
        valores_atuais[fname] = "" if val is None else str(val)

    return render_template(
        "app_servidor_solicitacoes.html",
        active_tab="solicitacoes",
        funcionario=func_obj,
        conta=conta,
        municipio=mun,
        categorias=app_servidor_service.CATEGORIAS_ALTERACAO,
        valores_atuais=valores_atuais,
        solicitacoes=solicitacoes,
    )


@app.route("/app-servidor/solicitacoes/nova", methods=["POST"])
def app_servidor_solicitacoes_nova():
    func_obj, _ = _obter_servidor_app_autenticado()
    if not func_obj:
        return redirect(url_for("app_servidor_acesso"))

    categoria = (request.form.get("categoria") or "").strip().upper()
    justificativa = (request.form.get("justificativa") or "").strip()

    if not justificativa or len(justificativa) < 5:
        flash("Informe uma justificativa clara (mínimo 5 caracteres) para sua solicitação.", "error")
        return redirect(url_for("app_servidor_solicitacoes"))

    try:
        dados_antes, dados_novos = app_servidor_service.preparar_dados_solicitacao(
            func_obj, categoria, request.form
        )
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("app_servidor_solicitacoes"))

    if categoria != "OUTROS" and not dados_novos:
        flash("Preencha ao menos um campo com o novo valor diferente do cadastro atual.", "warning")
        return redirect(url_for("app_servidor_solicitacoes"))

    try:
        anexo_nome, anexo_mime, anexo_b64 = app_servidor_service.validar_anexo_solicitacao(
            request.files.get("anexo")
        )
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("app_servidor_solicitacoes"))

    protocolo = app_servidor_service.gerar_protocolo_alteracao()
    sol = SolicitacaoAlteracaoCadastral(
        protocolo=protocolo,
        municipio_id=func_obj.municipio_id or (func_obj.secretaria.municipio_id if func_obj.secretaria else None),
        secretaria_id=func_obj.secretaria_id,
        funcionario_id=func_obj.id,
        categoria=categoria,
        dados_anteriores_json=json.dumps(dados_antes, ensure_ascii=False),
        dados_solicitados_json=json.dumps(dados_novos, ensure_ascii=False),
        justificativa=justificativa[:1500],
        anexo_nome=anexo_nome,
        anexo_mime=anexo_mime,
        anexo_b64=anexo_b64,
        status="PENDENTE",
    )
    db.session.add(sol)
    db.session.commit()

    flash(f"Solicitação enviada ao RH! Protocolo: {protocolo}.", "success")
    return redirect(url_for("app_servidor_solicitacoes"))


@app.route("/app-servidor/solicitacoes/<int:sol_id>/anexo")
def app_servidor_solicitacao_anexo(sol_id):
    sol = SolicitacaoAlteracaoCadastral.query.get_or_404(sol_id)
    is_owner = session.get("app_servidor_id") == sol.funcionario_id
    is_rh = (
        current_user.is_authenticated
        and security.has_permission(current_user, "view_solicitacoes_dados")
        and security.can_access_record(current_user, sol)
    )
    if not (is_owner or is_rh):
        abort(403)
    if not sol.anexo_b64:
        abort(404)
    raw = base64.b64decode(sol.anexo_b64)
    return send_file(
        io.BytesIO(raw),
        mimetype=sol.anexo_mime or "application/octet-stream",
        as_attachment=False,
        download_name=sol.anexo_nome or f"anexo_{sol.protocolo}",
    )


@app.route("/app-servidor/atestados", methods=["GET"])
def app_servidor_atestados():
    func_obj, conta = _obter_servidor_app_autenticado()
    if not func_obj:
        return redirect(url_for("app_servidor_acesso"))

    mun = _obter_municipio_app(func_obj)
    justificativas = (
        JustificativaFalta.query.filter_by(funcionario_id=func_obj.id)
        .order_by(JustificativaFalta.data_solicitacao.desc())
        .all()
    )
    return render_template(
        "app_servidor_atestados.html",
        active_tab="atestados",
        funcionario=func_obj,
        conta=conta,
        municipio=mun,
        justificativas=justificativas,
    )


@app.route("/app-servidor/atestados/novo", methods=["POST"])
def app_servidor_atestados_novo():
    func_obj, _ = _obter_servidor_app_autenticado()
    if not func_obj:
        return redirect(url_for("app_servidor_acesso"))

    motivo = (request.form.get("motivo_ausencia") or "").strip()
    dt_inicio_str = (request.form.get("data_inicio_afastamento") or "").strip()
    dias_str = (request.form.get("dias_solicitados") or "1").strip()

    if not motivo:
        flash("Informe o motivo da ausência ou atestado.", "error")
        return redirect(url_for("app_servidor_atestados"))

    dt_inicio = None
    if dt_inicio_str:
        try:
            dt_inicio = datetime.strptime(dt_inicio_str, "%Y-%m-%d").date()
        except ValueError:
            pass
    try:
        dias_req = max(1, min(365, int(dias_str)))
    except ValueError:
        dias_req = 1

    file = request.files.get("anexo")
    anexo_b64 = None
    ext = None
    ocr_res = {"crm": None, "cid": None, "dias": None}
    if file and file.filename:
        file_bytes = file.read()
        if len(file_bytes) > 5 * 1024 * 1024:
            flash("O arquivo do atestado ultrapassa o limite de 5 MB.", "error")
            return redirect(url_for("app_servidor_atestados"))
        if file_bytes:
            anexo_b64 = base64.b64encode(file_bytes).decode("utf-8")
            ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else "jpg"
            try:
                ocr_res = extrair_dados_ocr_atestado(file_bytes, file.filename)
            except Exception:
                ocr_res = {"crm": None, "cid": None, "dias": None}

    ano_atual = app_servidor_service.now_br().year
    protocolo = f"JUST-{ano_atual}-{str(uuid.uuid4().hex[:6]).upper()}"
    just = JustificativaFalta(
        protocolo=protocolo,
        funcionario_id=func_obj.id,
        secretaria_id=func_obj.secretaria_id,
        motivo_ausencia=motivo[:1500],
        data_inicio_afastamento=dt_inicio,
        dias_solicitados=dias_req,
        anexo_base64=anexo_b64,
        extensao_anexo=ext,
        crm_medico_ocr=ocr_res.get("crm"),
        cid_ocr=ocr_res.get("cid"),
        dias_atestado_ocr=ocr_res.get("dias"),
        status="PENDENTE",
    )
    db.session.add(just)
    db.session.commit()

    flash(f"Atestado/Justificativa enviado com sucesso! Protocolo: {protocolo}.", "success")
    return redirect(url_for("app_servidor_atestados"))


# ==============================================================================
# FILA DO RH — SOLICITAÇÕES DE ALTERAÇÃO CADASTRAL & GESTÃO DO APP SERVIDOR 360
# ==============================================================================


@app.route("/admin/solicitacoes-dados")
@login_required
@security.require_permission("view_solicitacoes_dados")
def admin_solicitacoes_dados():
    status_filtro = (request.args.get("status") or "PENDENTE").strip().upper()
    busca = (request.args.get("q") or "").strip().lower()

    base_q = security.scope_query(
        SolicitacaoAlteracaoCadastral.query, SolicitacaoAlteracaoCadastral, current_user
    )
    total_pendentes = base_q.filter(SolicitacaoAlteracaoCadastral.status == "PENDENTE").count()
    total_aprovadas = base_q.filter(SolicitacaoAlteracaoCadastral.status == "APROVADO").count()
    total_recusadas = base_q.filter(SolicitacaoAlteracaoCadastral.status == "RECUSADO").count()

    q = base_q
    if status_filtro in ("PENDENTE", "APROVADO", "RECUSADO"):
        q = q.filter(SolicitacaoAlteracaoCadastral.status == status_filtro)

    lista_raw = q.order_by(SolicitacaoAlteracaoCadastral.data_solicitacao.desc()).all()
    solicitacoes = []
    for s in lista_raw:
        nome_f = (s.funcionario.nome or "").lower() if s.funcionario else ""
        cpf_f = (s.funcionario.cpf or "") if s.funcionario else ""
        if busca and (busca not in nome_f and busca not in cpf_f.lower() and busca not in s.protocolo.lower()):
            continue
        solicitacoes.append({
            "obj": s,
            "categoria_label": app_servidor_service.CATEGORIAS_ALTERACAO.get(s.categoria, {}).get("label", s.categoria),
            "itens": app_servidor_service.formatar_diff_solicitacao(s.dados_anteriores_json, s.dados_solicitados_json),
        })

    # Contas ativas do SERVIDOR 360 dentro do escopo do usuário
    funcs_escopo = security.scope_query(Funcionario.query, Funcionario, current_user)
    contas_ativas = (
        ServidorContaApp.query.join(Funcionario, ServidorContaApp.funcionario_id == Funcionario.id)
        .filter(
            ServidorContaApp.primeiro_acesso_concluido.is_(True),
            Funcionario.id.in_(funcs_escopo.with_entities(Funcionario.id)),
        )
        .order_by(ServidorContaApp.ultimo_login_em.desc())
        .limit(50)
        .all()
    )

    url_app_publico = url_for("app_servidor_acesso", _external=True)
    qr_app_publico = app_servidor_service.gerar_qr_code_data_uri(url_app_publico)
    secretarias_escopo = security.scope_query(Secretaria.query, Secretaria, current_user).order_by(Secretaria.nome).all()
    push_ativos_total = (
        ServidorPushSubscription.query.join(Funcionario, ServidorPushSubscription.funcionario_id == Funcionario.id)
        .filter(
            ServidorPushSubscription.ativo.is_(True),
            Funcionario.id.in_(funcs_escopo.with_entities(Funcionario.id)),
        )
        .count()
    )

    return render_template(
        "admin_solicitacoes_dados.html",
        solicitacoes=solicitacoes,
        contas_ativas=contas_ativas,
        secretarias_escopo=secretarias_escopo,
        push_ativos_total=push_ativos_total,
        status_filtro=status_filtro,
        busca=busca,
        total_pendentes=total_pendentes,
        total_aprovadas=total_aprovadas,
        total_recusadas=total_recusadas,
        url_app_publico=url_app_publico,
        qr_app_publico=qr_app_publico,
    )


@app.route("/admin/solicitacoes-dados/<int:sol_id>/decidir", methods=["POST"])
@login_required
@security.require_permission("decide_solicitacoes_dados")
def admin_solicitacao_dados_decidir(sol_id):
    sol = SolicitacaoAlteracaoCadastral.query.get_or_404(sol_id)
    if not security.can_access_record(current_user, sol):
        registrar_violacao_acesso(f"Decisão solicitação cadastral ID={sol_id}")
        abort(403)

    if sol.status != "PENDENTE":
        flash("Esta solicitação já foi analisada anteriormente.", "warning")
        return redirect(url_for("admin_solicitacoes_dados"))

    acao = (request.form.get("acao") or "").strip().upper()
    motivo_recusa = (request.form.get("motivo_recusa") or "").strip()
    func_obj = db.session.get(Funcionario, sol.funcionario_id)
    if not func_obj:
        flash("Servidor vinculado não encontrado.", "error")
        return redirect(url_for("admin_solicitacoes_dados"))

    agora = datetime.utcnow()
    if acao == "APROVAR":
        try:
            solicitados = json.loads(sol.dados_solicitados_json or "{}") or {}
        except Exception:
            solicitados = {}
        antes, depois = app_servidor_service.aplicar_alteracao_no_funcionario(func_obj, solicitados)
        sol.status = "APROVADO"
        sol.analisado_por_id = current_user.id
        sol.data_analise = agora
        db.session.commit()

        db.session.add(
            LogAuditoria(
                usuario_id=current_user.id,
                secretaria_id=func_obj.secretaria_id,
                nivel="INFO",
                acao="SOLICITACAO_DADOS_APROVADA",
                alvo=f"Protocolo {sol.protocolo} aprovado para {func_obj.nome} ({len(depois)} campo(s) atualizado(s))",
                tabela_afetada="funcionario",
                registro_id=func_obj.id,
                dados_antigos=json.dumps(antes, ensure_ascii=False, default=str),
                dados_novos=json.dumps(depois, ensure_ascii=False, default=str),
                ip_origem=obter_ip_cliente(),
                user_agent=(request.headers.get("User-Agent") or "")[:250],
                rota_acessada=request.path,
            )
        )
        db.session.commit()
        try:
            notificar_servidor_pwa(
                funcionario_id=func_obj.id,
                titulo="Alteração Cadastral Aprovada",
                mensagem=f"Protocolo {sol.protocolo} aprovado pelo RH! Sua ficha já foi atualizada.",
                tipo="ALTERACAO_CADASTRAL",
                url_destino="/app-servidor/dados",
                criado_por_id=current_user.id,
            )
        except Exception:
            pass
        flash(f"Solicitação {sol.protocolo} aprovada e ficha de {func_obj.nome} atualizada!", "success")

    elif acao == "RECUSAR":
        if not motivo_recusa:
            flash("Informe o motivo da recusa para orientar o servidor.", "error")
            return redirect(url_for("admin_solicitacoes_dados"))
        sol.status = "RECUSADO"
        sol.motivo_recusa = motivo_recusa[:1000]
        sol.analisado_por_id = current_user.id
        sol.data_analise = agora
        db.session.add(
            LogAuditoria(
                usuario_id=current_user.id,
                secretaria_id=func_obj.secretaria_id,
                nivel="WARNING",
                acao="SOLICITACAO_DADOS_RECUSADA",
                alvo=f"Protocolo {sol.protocolo} recusado para {func_obj.nome}: {motivo_recusa[:180]}",
                tabela_afetada="solicitacao_alteracao_cadastral",
                registro_id=sol.id,
                ip_origem=obter_ip_cliente(),
                user_agent=(request.headers.get("User-Agent") or "")[:250],
                rota_acessada=request.path,
            )
        )
        db.session.commit()
        try:
            notificar_servidor_pwa(
                funcionario_id=func_obj.id,
                titulo="Alteração Cadastral Recusada",
                mensagem=f"Protocolo {sol.protocolo}: {motivo_recusa[:140]}",
                tipo="ALTERACAO_CADASTRAL",
                url_destino="/app-servidor/solicitacoes",
                criado_por_id=current_user.id,
            )
        except Exception:
            pass
        flash(f"Solicitação {sol.protocolo} recusada com justificativa registrada.", "warning")
    else:
        flash("Ação inválida.", "error")

    return redirect(url_for("admin_solicitacoes_dados"))


@app.route("/admin/app-servidor/resetar-acesso/<int:func_id>", methods=["POST"])
@login_required
@security.require_permission("decide_solicitacoes_dados")
def admin_app_servidor_resetar_acesso(func_id):
    func_obj = Funcionario.query.get_or_404(func_id)
    if not security.can_access_record(current_user, func_obj):
        registrar_violacao_acesso(f"Reset acesso SERVIDOR 360 func_id={func_id}")
        abort(403)

    conta = ServidorContaApp.query.filter_by(funcionario_id=func_obj.id).first()
    if conta:
        conta.set_password(secrets.token_urlsafe(32))
        conta.primeiro_acesso_concluido = False
        conta.facial_verificado = False
        conta.tentativas_falhas = 0
        conta.bloqueado_ate = None
        # Revoga também passkeys biométricas antigas por segurança
        ServidorPasskey.query.filter_by(funcionario_id=func_obj.id, ativo=True).update({"ativo": False})
        db.session.add(
            LogAuditoria(
                usuario_id=current_user.id,
                secretaria_id=func_obj.secretaria_id,
                nivel="WARNING",
                acao="APP_SERVIDOR_RESET_ACESSO",
                alvo=f"Acesso SERVIDOR 360 reiniciado para {func_obj.nome} (exigirá novo 1º acesso com reconhecimento facial)",
                tabela_afetada="servidor_conta_app",
                registro_id=conta.id,
                ip_origem=obter_ip_cliente(),
                user_agent=(request.headers.get("User-Agent") or "")[:250],
                rota_acessada=request.path,
            )
        )
        db.session.commit()
        flash(
            f"Acesso de {func_obj.nome} no SERVIDOR 360 reiniciado! O servidor já pode refazer o Primeiro Acesso com reconhecimento facial.",
            "success",
        )
    else:
        flash("Este servidor ainda não possui conta ativada no SERVIDOR 360.", "warning")

    return redirect(request.referrer or url_for("admin_solicitacoes_dados"))


# ==============================================================================
# WEB PUSH (VAPID) + CENTRAL DE NOTIFICAÇÕES + PASSKEY / WEBAUTHN (DIGITAL/FACEID)
# ==============================================================================


def _obter_ou_criar_vapid():
    """
    Retorna (public_key_b64url, private_pem, subject).
    Prioriza variáveis de ambiente VAPID_PUBLIC_KEY/VAPID_PRIVATE_KEY; caso não
    estejam configuradas, gera automaticamente e persiste cifrado em PwaVapidConfig
    (garantindo persistência no PostgreSQL do Railway entre deploys).
    """
    env_pub = (os.getenv("VAPID_PUBLIC_KEY") or "").strip()
    env_priv = (os.getenv("VAPID_PRIVATE_KEY") or "").strip()
    env_sub = (os.getenv("VAPID_CLAIMS_SUB") or "mailto:suporte@gestoor360.com.br").strip()
    if env_pub and env_priv:
        return env_pub, env_priv.replace("\\n", "\n"), env_sub

    cfg = PwaVapidConfig.query.order_by(PwaVapidConfig.id.asc()).first()
    if cfg:
        try:
            priv_pem = pwa_native_service.descriptografar_segredo(
                cfg.private_key_enc, app.config["SECRET_KEY"]
            )
            return cfg.public_key, priv_pem, cfg.subject or env_sub
        except Exception:
            pass

    pub_key, priv_pem = pwa_native_service.gerar_par_chaves_vapid()
    priv_enc = pwa_native_service.criptografar_segredo(priv_pem, app.config["SECRET_KEY"])
    if not cfg:
        cfg = PwaVapidConfig(public_key=pub_key, private_key_enc=priv_enc, subject=env_sub)
        db.session.add(cfg)
    else:
        cfg.public_key = pub_key
        cfg.private_key_enc = priv_enc
    db.session.commit()
    return pub_key, priv_pem, env_sub


def _disparar_push_em_lote(notif_id: int, sub_rows: list, titulo: str, mensagem: str, url_destino: str, tag: str, priv_pem: str, subject: str):
    """Envia Web Push para lista de subscriptions e desativa automaticamente endpoints 404/410."""
    import threading

    def _worker():
        with app.app_context():
            enviou_algum = False
            expirados = []
            enviados_ids = []
            for s in sub_rows:
                ok, exp, _ = pwa_native_service.enviar_web_push_unico(
                    endpoint=s["endpoint"],
                    p256dh=s["p256dh"],
                    auth=s["auth"],
                    titulo=titulo,
                    mensagem=mensagem,
                    url_destino=url_destino,
                    tag=tag,
                    vapid_private_pem=priv_pem,
                    vapid_subject=subject,
                )
                if ok:
                    enviou_algum = True
                    enviados_ids.append(s["id"])
                elif exp:
                    expirados.append(s["id"])
            try:
                agora = datetime.utcnow()
                if expirados:
                    ServidorPushSubscription.query.filter(
                        ServidorPushSubscription.id.in_(expirados)
                    ).update({"ativo": False}, synchronize_session=False)
                if enviados_ids:
                    ServidorPushSubscription.query.filter(
                        ServidorPushSubscription.id.in_(enviados_ids)
                    ).update({"ultimo_envio_em": agora}, synchronize_session=False)
                if enviou_algum and notif_id:
                    notif = db.session.get(NotificacaoServidor, notif_id)
                    if notif:
                        notif.push_enviado = True
                db.session.commit()
            except Exception:
                db.session.rollback()

    if app.config.get("TESTING"):
        return
    threading.Thread(target=_worker, daemon=True).start()


def notificar_servidor_pwa(
    funcionario_id: int,
    titulo: str,
    mensagem: str,
    tipo: str = "SISTEMA",
    url_destino: str = "/app-servidor/inicio",
    criado_por_id: int = None,
):
    """
    Grava notificação na Central do App (sininho) e dispara Web Push real para
    todos os celulares inscritos deste servidor.
    """
    func_obj = db.session.get(Funcionario, int(funcionario_id))
    if not func_obj:
        return None

    notif = NotificacaoServidor(
        funcionario_id=func_obj.id,
        municipio_id=func_obj.municipio_id or (func_obj.secretaria.municipio_id if func_obj.secretaria else None),
        secretaria_id=func_obj.secretaria_id,
        tipo=(tipo or "SISTEMA")[:40],
        titulo=(titulo or "SERVIDOR 360")[:140],
        mensagem=(mensagem or "")[:1500],
        url_destino=(url_destino or "/app-servidor/inicio")[:255],
        criado_por_id=criado_por_id,
    )
    db.session.add(notif)
    db.session.commit()

    subs = ServidorPushSubscription.query.filter_by(
        funcionario_id=func_obj.id, ativo=True
    ).all()
    if subs:
        _, priv_pem, subject = _obter_ou_criar_vapid()
        sub_rows = [
            {"id": s.id, "endpoint": s.endpoint, "p256dh": s.p256dh, "auth": s.auth}
            for s in subs
        ]
        _disparar_push_em_lote(
            notif_id=notif.id,
            sub_rows=sub_rows,
            titulo=notif.titulo,
            mensagem=notif.mensagem,
            url_destino=notif.url_destino,
            tag=f"s360-{tipo.lower()}-{notif.id}",
            priv_pem=priv_pem,
            subject=subject,
        )
    return notif


# --- APIs WEB PUSH & NOTIFICAÇÕES (SERVIDOR AUTENTICADO) ---


@app.route("/app-servidor/api/push/public-key")
def app_servidor_api_push_public_key():
    func_obj, _ = _obter_servidor_app_autenticado()
    if not func_obj:
        return jsonify({"success": False, "message": "Não autenticado."}), 401
    pub_key, _, _ = _obter_ou_criar_vapid()
    return jsonify({"success": True, "public_key": pub_key})


@app.route("/app-servidor/api/push/inscrever", methods=["POST"])
def app_servidor_api_push_inscrever():
    func_obj, _ = _obter_servidor_app_autenticado()
    if not func_obj:
        return jsonify({"success": False, "message": "Sessão expirada."}), 401

    data = request.get_json(silent=True) or {}
    sub_obj = data.get("subscription") or data
    endpoint = (sub_obj.get("endpoint") or "").strip()
    keys = sub_obj.get("keys") or {}
    p256dh = (keys.get("p256dh") or "").strip()
    auth = (keys.get("auth") or "").strip()

    if not endpoint or not p256dh or not auth:
        return jsonify({"success": False, "message": "Inscrição Web Push inválida."}), 400

    dispositivo = pwa_native_service.detectar_nome_dispositivo(request.headers.get("User-Agent") or "")
    existing = ServidorPushSubscription.query.filter_by(endpoint=endpoint).first()
    if existing:
        existing.funcionario_id = func_obj.id
        existing.municipio_id = func_obj.municipio_id
        existing.p256dh = p256dh
        existing.auth = auth
        existing.dispositivo = dispositivo
        existing.ativo = True
    else:
        db.session.add(
            ServidorPushSubscription(
                funcionario_id=func_obj.id,
                municipio_id=func_obj.municipio_id,
                endpoint=endpoint,
                p256dh=p256dh,
                auth=auth,
                dispositivo=dispositivo,
                ativo=True,
            )
        )
    db.session.commit()

    return jsonify({
        "success": True,
        "dispositivo": dispositivo,
        "message": "Notificações Push ativadas neste aparelho!",
    })


@app.route("/app-servidor/api/push/cancelar", methods=["POST"])
def app_servidor_api_push_cancelar():
    func_obj, _ = _obter_servidor_app_autenticado()
    if not func_obj:
        return jsonify({"success": False, "message": "Sessão expirada."}), 401

    data = request.get_json(silent=True) or {}
    endpoint = (data.get("endpoint") or "").strip()
    if endpoint:
        ServidorPushSubscription.query.filter_by(
            funcionario_id=func_obj.id, endpoint=endpoint
        ).update({"ativo": False})
    else:
        ServidorPushSubscription.query.filter_by(
            funcionario_id=func_obj.id
        ).update({"ativo": False})
    db.session.commit()
    return jsonify({"success": True, "message": "Notificações desativadas neste aparelho."})


@app.route("/app-servidor/api/notificacoes")
def app_servidor_api_notificacoes():
    func_obj, _ = _obter_servidor_app_autenticado()
    if not func_obj:
        return jsonify({"success": False, "message": "Não autenticado."}), 401

    lista = (
        NotificacaoServidor.query.filter_by(funcionario_id=func_obj.id)
        .order_by(NotificacaoServidor.criado_em.desc())
        .limit(25)
        .all()
    )
    nao_lidas = sum(1 for n in lista if not n.lida)
    return jsonify({
        "success": True,
        "nao_lidas": nao_lidas,
        "itens": [
            {
                "id": n.id,
                "tipo": n.tipo,
                "titulo": n.titulo,
                "mensagem": n.mensagem,
                "url": n.url_destino or "/app-servidor/inicio",
                "lida": bool(n.lida),
                "data": n.criado_em.strftime("%d/%m/%Y %H:%M") if n.criado_em else "",
            }
            for n in lista
        ],
    })


@app.route("/app-servidor/api/notificacoes/ler", methods=["POST"])
def app_servidor_api_notificacoes_ler():
    func_obj, _ = _obter_servidor_app_autenticado()
    if not func_obj:
        return jsonify({"success": False, "message": "Não autenticado."}), 401

    data = request.get_json(silent=True) or {}
    notif_id = data.get("id")
    agora = datetime.utcnow()
    if notif_id:
        n = NotificacaoServidor.query.filter_by(id=int(notif_id), funcionario_id=func_obj.id).first()
        if n and not n.lida:
            n.lida = True
            n.lida_em = agora
    else:
        NotificacaoServidor.query.filter_by(
            funcionario_id=func_obj.id, lida=False
        ).update({"lida": True, "lida_em": agora})
    db.session.commit()
    return jsonify({"success": True})


# --- APIs PASSKEY / WEBAUTHN (DIGITAL / FACEID DO CELULAR) ---


@app.route("/app-servidor/api/passkey/registrar/opcoes", methods=["POST"])
def app_servidor_api_passkey_reg_opcoes():
    func_obj, _ = _obter_servidor_app_autenticado()
    if not func_obj:
        return jsonify({"success": False, "message": "Sessão expirada."}), 401

    rp_id, _ = pwa_native_service.resolver_rp_e_origin(request)
    existentes = [
        p.credential_id
        for p in ServidorPasskey.query.filter_by(funcionario_id=func_obj.id, ativo=True).all()
    ]
    opts, challenge_b64 = pwa_native_service.gerar_opcoes_registro_passkey(
        funcionario_id=func_obj.id,
        cpf_formatado=app_servidor_service.formatar_cpf(func_obj.cpf),
        nome_completo=func_obj.nome,
        credenciais_existentes_b64=existentes,
        rp_id=rp_id,
    )
    session["passkey_reg_challenge"] = {
        "challenge": challenge_b64,
        "funcionario_id": func_obj.id,
        "exp": datetime.utcnow().timestamp() + 300,
    }
    session.modified = True
    return jsonify({"success": True, "options": opts})


@app.route("/app-servidor/api/passkey/registrar/verificar", methods=["POST"])
def app_servidor_api_passkey_reg_verificar():
    func_obj, _ = _obter_servidor_app_autenticado()
    if not func_obj:
        return jsonify({"success": False, "message": "Sessão expirada."}), 401

    st = session.pop("passkey_reg_challenge", None) or {}
    if (
        not st
        or int(st.get("funcionario_id") or 0) != func_obj.id
        or datetime.utcnow().timestamp() > float(st.get("exp") or 0)
    ):
        return jsonify({"success": False, "message": "Desafio biométrico expirado. Tente novamente."}), 400

    data = request.get_json(silent=True) or {}
    credential = data.get("credential") or data
    rp_id, origin = pwa_native_service.resolver_rp_e_origin(request)

    try:
        verified = pwa_native_service.verificar_registro_passkey(
            credential_json=credential,
            expected_challenge_b64=st["challenge"],
            rp_id=rp_id,
            expected_origin=origin,
        )
    except Exception as exc:
        return jsonify({"success": False, "message": f"Falha ao validar biometria do aparelho: {exc}"}), 400

    dispositivo = pwa_native_service.detectar_nome_dispositivo(request.headers.get("User-Agent") or "")
    pk = ServidorPasskey.query.filter_by(credential_id=verified["credential_id"]).first()
    if pk:
        pk.funcionario_id = func_obj.id
        pk.public_key_b64 = verified["public_key_b64"]
        pk.sign_count = verified["sign_count"]
        pk.dispositivo = dispositivo
        pk.ativo = True
    else:
        pk = ServidorPasskey(
            funcionario_id=func_obj.id,
            municipio_id=func_obj.municipio_id,
            credential_id=verified["credential_id"],
            public_key_b64=verified["public_key_b64"],
            sign_count=verified["sign_count"],
            aaguid=verified["aaguid"],
            dispositivo=dispositivo,
            ativo=True,
        )
        db.session.add(pk)
    db.session.commit()

    try:
        db.session.add(
            LogAuditoria(
                usuario_id=None,
                secretaria_id=func_obj.secretaria_id,
                nivel="INFO",
                acao="APP_SERVIDOR_PASSKEY_CADASTRADA",
                alvo=f"Digital/FaceID ativada por {func_obj.nome} ({dispositivo})",
                tabela_afetada="servidor_passkey",
                registro_id=pk.id,
                ip_origem=obter_ip_cliente(),
                user_agent=(request.headers.get("User-Agent") or "")[:250],
                rota_acessada=request.path,
            )
        )
        db.session.commit()
    except Exception:
        db.session.rollback()

    return jsonify({
        "success": True,
        "id": pk.id,
        "dispositivo": dispositivo,
        "message": f"Acesso rápido por Digital / FaceID ativado ({dispositivo})!",
    })


@app.route("/app-servidor/api/passkey/remover/<int:pk_id>", methods=["POST"])
def app_servidor_api_passkey_remover(pk_id):
    func_obj, _ = _obter_servidor_app_autenticado()
    if not func_obj:
        return jsonify({"success": False, "message": "Sessão expirada."}), 401

    pk = ServidorPasskey.query.filter_by(id=pk_id, funcionario_id=func_obj.id).first()
    if not pk:
        return jsonify({"success": False, "message": "Credencial não encontrada."}), 404
    pk.ativo = False
    db.session.commit()
    return jsonify({"success": True, "message": "Acesso biométrico removido deste dispositivo."})


@app.route("/app-servidor/api/passkey/login/opcoes", methods=["POST"])
def app_servidor_api_passkey_login_opcoes():
    client_ip = obter_ip_cliente()
    limited, retry_after = security.login_rate_limiter.is_limited(
        f"app_srv_pk:{client_ip}", max_attempts=20, window_seconds=300
    )
    if limited:
        return jsonify({"success": False, "message": f"Muitas tentativas. Aguarde {retry_after}s."}), 429

    data = request.get_json(silent=True) or {}
    cpf_raw = (data.get("cpf") or "").strip()
    cred_ids = []

    if cpf_raw:
        func_found = _buscar_funcionario_por_cpf(cpf_raw)
        if not func_found or not func_found.ativo or not func_found.validado:
            return jsonify({"success": False, "message": "Cadastro não encontrado ou pendente de validação."}), 400
        pks = ServidorPasskey.query.filter_by(funcionario_id=func_found.id, ativo=True).all()
        if not pks:
            return jsonify({
                "success": False,
                "message": "Nenhuma Digital/FaceID cadastrada para este CPF ainda. Entre com sua senha uma vez e ative na tela inicial.",
            }), 400
        cred_ids = [p.credential_id for p in pks]

    rp_id, _ = pwa_native_service.resolver_rp_e_origin(request)
    opts, challenge_b64 = pwa_native_service.gerar_opcoes_login_passkey(
        credenciais_permitidas_b64=cred_ids,
        rp_id=rp_id,
    )
    session["passkey_login_challenge"] = {
        "challenge": challenge_b64,
        "exp": datetime.utcnow().timestamp() + 300,
    }
    session.modified = True
    return jsonify({"success": True, "options": opts})


@app.route("/app-servidor/api/passkey/login/verificar", methods=["POST"])
def app_servidor_api_passkey_login_verificar():
    client_ip = obter_ip_cliente()
    rate_key = f"app_srv_pk:{client_ip}"
    st = session.pop("passkey_login_challenge", None) or {}
    if not st or datetime.utcnow().timestamp() > float(st.get("exp") or 0):
        return jsonify({"success": False, "message": "Desafio biométrico expirado. Tente novamente."}), 400

    data = request.get_json(silent=True) or {}
    credential = data.get("credential") or data
    cred_id = (credential.get("id") or credential.get("rawId") or "").strip()
    if not cred_id:
        security.login_rate_limiter.register_failure(rate_key)
        return jsonify({"success": False, "message": "Credencial biométrica ausente."}), 400

    pk = ServidorPasskey.query.filter_by(credential_id=cred_id, ativo=True).first()
    if not pk:
        security.login_rate_limiter.register_failure(rate_key)
        return jsonify({"success": False, "message": "Esta Digital/FaceID não está vinculada a uma conta ativa."}), 401

    func_obj = db.session.get(Funcionario, pk.funcionario_id)
    conta = ServidorContaApp.query.filter_by(funcionario_id=pk.funcionario_id).first() if func_obj else None
    if (
        not func_obj
        or not func_obj.ativo
        or not func_obj.validado
        or not conta
        or not conta.ativo
        or not conta.primeiro_acesso_concluido
    ):
        return jsonify({"success": False, "message": "Conta indisponível para acesso biométrico."}), 403

    rp_id, origin = pwa_native_service.resolver_rp_e_origin(request)
    try:
        new_sign_count = pwa_native_service.verificar_login_passkey(
            credential_json=credential,
            expected_challenge_b64=st["challenge"],
            rp_id=rp_id,
            expected_origin=origin,
            public_key_b64=pk.public_key_b64,
            current_sign_count=pk.sign_count,
        )
    except Exception as exc:
        security.login_rate_limiter.register_failure(rate_key)
        return jsonify({"success": False, "message": f"Autenticação biométrica inválida: {exc}"}), 401

    agora = datetime.utcnow()
    pk.sign_count = new_sign_count
    pk.ultimo_uso_em = agora
    conta.tentativas_falhas = 0
    conta.bloqueado_ate = None
    conta.ultimo_login_em = agora
    conta.ultimo_login_ip = client_ip
    conta.ultimo_user_agent = (request.headers.get("User-Agent") or "")[:250]
    db.session.commit()
    security.login_rate_limiter.reset(rate_key)

    session["app_servidor_id"] = func_obj.id
    session["servidor_id"] = func_obj.id
    session["servidor_nome"] = func_obj.nome
    session["servidor_cpf"] = func_obj.cpf
    session.permanent = True

    return jsonify({
        "success": True,
        "redirect": url_for("app_servidor_inicio"),
    })


# --- ENVIO DE COMUNICADO PUSH PELO PAINEL DO RH / GESTÃO ---


@app.route("/admin/app-servidor/enviar-comunicado", methods=["POST"])
@login_required
@security.require_permission("decide_solicitacoes_dados")
def admin_app_servidor_enviar_comunicado():
    titulo = (request.form.get("titulo") or "").strip()
    mensagem = (request.form.get("mensagem") or "").strip()
    destino_sec_id = (request.form.get("secretaria_id") or "").strip()
    url_destino = (request.form.get("url_destino") or "/app-servidor/inicio").strip()
    if not url_destino.startswith("/app-servidor"):
        url_destino = "/app-servidor/inicio"

    if not titulo or not mensagem:
        flash("Informe o título e a mensagem do comunicado.", "error")
        return redirect(url_for("admin_solicitacoes_dados"))

    funcs_q = security.scope_query(
        Funcionario.query.filter_by(ativo=True, validado=True), Funcionario, current_user
    )
    if destino_sec_id.isdigit():
        sec_int = int(destino_sec_id)
        if security.has_global_scope(current_user) or getattr(current_user, "secretaria_id", None) == sec_int:
            funcs_q = funcs_q.filter(Funcionario.secretaria_id == sec_int)

    # Envia para servidores com conta ativada no SERVIDOR 360 dentro do escopo
    contas = (
        ServidorContaApp.query.filter(
            ServidorContaApp.ativo.is_(True),
            ServidorContaApp.primeiro_acesso_concluido.is_(True),
            ServidorContaApp.funcionario_id.in_(funcs_q.with_entities(Funcionario.id)),
        ).all()
    )

    if not contas:
        flash("Nenhum servidor com conta ativa no SERVIDOR 360 encontrado para este público.", "warning")
        return redirect(url_for("admin_solicitacoes_dados"))

    total_enviados = 0
    for c in contas:
        notificar_servidor_pwa(
            funcionario_id=c.funcionario_id,
            titulo=titulo,
            mensagem=mensagem,
            tipo="COMUNICADO",
            url_destino=url_destino,
            criado_por_id=current_user.id,
        )
        total_enviados += 1

    try:
        db.session.add(
            LogAuditoria(
                usuario_id=current_user.id,
                secretaria_id=getattr(current_user, "secretaria_id", None),
                nivel="INFO",
                acao="APP_SERVIDOR_COMUNICADO_PUSH",
                alvo=f"Comunicado '{titulo[:80]}' enviado para {total_enviados} servidor(es) no SERVIDOR 360",
                tabela_afetada="notificacao_servidor",
                ip_origem=obter_ip_cliente(),
                user_agent=(request.headers.get("User-Agent") or "")[:250],
                rota_acessada=request.path,
            )
        )
        db.session.commit()
    except Exception:
        db.session.rollback()

    flash(
        f"Comunicado enviado para {total_enviados} servidor(es) no SERVIDOR 360 (sininho + notificação Push no celular)!",
        "success",
    )
    return redirect(url_for("admin_solicitacoes_dados"))


# ==============================================================================
# ESTRUTURA POR SECRETARIA — GESTORES/SECRETÁRIOS, FUNÇÕES, LOCAIS & CONTRATOS
# ==============================================================================


def obter_gestor_ativo_secretaria(secretaria_id):
    if not secretaria_id:
        return None
    return (
        GestorSecretaria.query.filter_by(secretaria_id=int(secretaria_id), ativo=True)
        .order_by(GestorSecretaria.id.desc())
        .first()
    )


def obter_assinatura_oficial_secretaria(secretaria_id, municipio_id=None):
    sec = db.session.get(Secretaria, int(secretaria_id)) if secretaria_id else None
    mun_id = municipio_id or (sec.municipio_id if sec else None)
    mun = db.session.get(Municipio, int(mun_id)) if mun_id else Municipio.query.order_by(Municipio.id.asc()).first()
    cfg_sign = ConfiguracaoGestoorSign.query.filter_by(municipio_id=mun.id).first() if mun else None
    gestor = obter_gestor_ativo_secretaria(sec.id) if sec else None
    return contrato_template_service.montar_dict_assinatura_gestor(
        gestor=gestor, secretaria=sec, municipio=mun, cfg_sign=cfg_sign
    )


def obter_funcoes_da_secretaria(secretaria_id):
    if not secretaria_id:
        return Funcao.query.order_by(Funcao.nome).all()
    return (
        Funcao.query.filter(
            (Funcao.secretaria_id == int(secretaria_id))
            | (Funcao.compartilhada.is_(True))
        )
        .order_by(Funcao.nome)
        .all()
    )


def obter_locais_da_secretaria(secretaria_id):
    if not secretaria_id:
        return LocalTrabalho.query.order_by(LocalTrabalho.nome).all()
    return (
        LocalTrabalho.query.filter_by(secretaria_id=int(secretaria_id))
        .order_by(LocalTrabalho.nome)
        .all()
    )


def obter_modelo_contrato_efetivo(secretaria_id, municipio_id=None):
    sec = db.session.get(Secretaria, int(secretaria_id)) if secretaria_id else None
    mun_id = municipio_id or (sec.municipio_id if sec else None)
    mun = db.session.get(Municipio, int(mun_id)) if mun_id else Municipio.query.order_by(Municipio.id.asc()).first()
    modelo_db = ModeloContratoSecretaria.query.filter_by(secretaria_id=sec.id).first() if sec else None
    return contrato_template_service.serializar_modelo_para_dict(modelo_db, secretaria=sec, municipio=mun)


def _pode_gerenciar_secretaria(user, sec_id: int) -> bool:
    if not sec_id:
        return False
    if security.has_global_scope(user):
        return True
    return getattr(user, "secretaria_id", None) == int(sec_id)


@app.route("/api/secretaria/<int:sec_id>/estrutura")
@login_required
@security.require_permission("view_rh", api=True)
def api_secretaria_estrutura(sec_id):
    if not _pode_gerenciar_secretaria(current_user, sec_id):
        return jsonify({"success": False, "message": "Acesso negado a esta secretaria."}), 403

    sec = db.session.get(Secretaria, sec_id)
    if not sec:
        return jsonify({"success": False, "message": "Secretaria não encontrada."}), 404

    mun = db.session.get(Municipio, sec.municipio_id) if sec.municipio_id else Municipio.query.order_by(Municipio.id.asc()).first()

    # Funções da secretaria (+ compartilhadas)
    funcoes_list = (
        Funcao.query.filter((Funcao.secretaria_id == sec.id) | (Funcao.compartilhada.is_(True)))
        .order_by(Funcao.nome)
        .all()
    )
    locais_list = LocalTrabalho.query.filter_by(secretaria_id=sec.id).order_by(LocalTrabalho.nome).all()

    gestor_ativo = obter_gestor_ativo_secretaria(sec.id)
    gestores_hist = (
        GestorSecretaria.query.filter_by(secretaria_id=sec.id, ativo=False)
        .order_by(GestorSecretaria.data_exoneracao.desc(), GestorSecretaria.id.desc())
        .all()
    )

    gestor_dict = None
    if gestor_ativo:
        gestor_dict = {
            "id": gestor_ativo.id,
            "tratamento": gestor_ativo.tratamento or "Sr.(a)",
            "nome_completo": gestor_ativo.nome_completo or "",
            "cpf": gestor_ativo.cpf or "",
            "rg": gestor_ativo.rg or "",
            "orgao_emissor_rg": gestor_ativo.orgao_emissor_rg or "",
            "nacionalidade": gestor_ativo.nacionalidade or "brasileiro(a)",
            "estado_civil": gestor_ativo.estado_civil or "",
            "profissao_formacao": gestor_ativo.profissao_formacao or "",
            "endereco": gestor_ativo.endereco or "",
            "telefone": gestor_ativo.telefone or "",
            "email": gestor_ativo.email or "",
            "cargo_oficial": gestor_ativo.cargo_oficial or "",
            "tipo_ato_nomeacao": gestor_ativo.tipo_ato_nomeacao or "DECRETO",
            "numero_ato_nomeacao": gestor_ativo.numero_ato_nomeacao or "",
            "data_nomeacao": gestor_ativo.data_nomeacao.isoformat() if gestor_ativo.data_nomeacao else "",
            "data_posse": gestor_ativo.data_posse.isoformat() if gestor_ativo.data_posse else "",
            "diario_oficial_ref": gestor_ativo.diario_oficial_ref or "",
            "anexo_ato_nome": gestor_ativo.anexo_ato_nome or "",
            "tem_anexo_ato": bool(gestor_ativo.anexo_ato_b64),
            "assinatura_b64": gestor_ativo.assinatura_b64 or "",
            "usar_em_relatorios": bool(gestor_ativo.usar_em_relatorios),
            "usar_em_contratos": bool(gestor_ativo.usar_em_contratos),
            "carimbo_linha1": gestor_ativo.carimbo_linha1 or "",
            "carimbo_linha2": gestor_ativo.carimbo_linha2 or "",
            "ato_resumo": contrato_template_service.formatar_ato_nomeacao(gestor_ativo),
        }
    else:
        # Pré-preenche com os dados legados de Secretaria para facilitar o cadastro completo
        gestor_dict = {
            "id": None,
            "tratamento": "Sr.(a)",
            "nome_completo": sec.secretario_nome or "",
            "cpf": sec.secretario_cpf or "",
            "rg": "",
            "orgao_emissor_rg": "",
            "nacionalidade": "brasileiro(a)",
            "estado_civil": "",
            "profissao_formacao": "",
            "endereco": sec.endereco or "",
            "telefone": sec.telefone or "",
            "email": sec.email or "",
            "cargo_oficial": sec.secretario_cargo or f"Secretário(a) — {sec.nome}",
            "tipo_ato_nomeacao": "DECRETO",
            "numero_ato_nomeacao": sec.secretario_portaria or "",
            "data_nomeacao": "",
            "data_posse": "",
            "diario_oficial_ref": "",
            "anexo_ato_nome": "",
            "tem_anexo_ato": False,
            "assinatura_b64": "",
            "usar_em_relatorios": True,
            "usar_em_contratos": True,
            "carimbo_linha1": "",
            "carimbo_linha2": "",
            "ato_resumo": sec.secretario_portaria or "",
        }

    modelo_dict = obter_modelo_contrato_efetivo(sec.id, sec.municipio_id)
    modelo_db = ModeloContratoSecretaria.query.filter_by(secretaria_id=sec.id).first()

    return jsonify({
        "success": True,
        "secretaria": {
            "id": sec.id,
            "nome": sec.nome,
            "sigla": sec.sigla or "",
            "cnpj": sec.cnpj or (mun.cnpj if mun else ""),
            "endereco": sec.endereco or (mun.endereco if mun else ""),
            "eh_educacao": educacao_indicadores_service.eh_secretaria_educacao(sec),
        },
        "funcoes": [
            {
                "id": f.id,
                "nome": f.nome,
                "secretaria_id": f.secretaria_id,
                "compartilhada": bool(f.compartilhada),
                "protegida": f.nome in [
                    "PROFISSIONAL DE APOIO ESCOLAR (CUIDADOR)",
                    "PROFISSIONAL DE APOIO / CUIDADOR",
                    "PROFISSIONAL DE APOIO (CUIDADOR)",
                ],
            }
            for f in funcoes_list
        ],
        "locais": [
            {
                "id": l.id,
                "nome": l.nome,
                "tipo_unidade": l.tipo_unidade or "UNIDADE",
                "secretaria_id": l.secretaria_id,
                "latitude": l.latitude,
                "longitude": l.longitude,
                "raio_permitido": l.raio_permitido or 50,
                "anos_ofertados": l.anos_ofertados_lista,
                "anos_ofertados_resumo": l.anos_ofertados_resumo,
            }
            for l in locais_list
        ],
        "gestor": gestor_dict,
        "historico_gestores": [
            {
                "id": g.id,
                "nome_completo": g.nome_completo,
                "cargo_oficial": g.cargo_oficial,
                "ato_resumo": contrato_template_service.formatar_ato_nomeacao(g),
                "data_nomeacao": g.data_nomeacao.strftime("%d/%m/%Y") if g.data_nomeacao else "—",
                "data_exoneracao": g.data_exoneracao.strftime("%d/%m/%Y") if g.data_exoneracao else "—",
                "ato_exoneracao": g.ato_exoneracao or "",
                "tem_anexo_ato": bool(g.anexo_ato_b64),
            }
            for g in gestores_hist
        ],
        "modelo_contrato": modelo_dict,
        "modelo_personalizado": bool(modelo_db),
    })


@app.route("/admin/secretaria/<int:sec_id>/gestor/salvar", methods=["POST"])
@login_required
@security.require_permission("manage_gestor_secretaria")
def admin_salvar_gestor_secretaria(sec_id):
    if not _pode_gerenciar_secretaria(current_user, sec_id):
        registrar_violacao_acesso(f"Salvar gestor secretaria_id={sec_id}")
        abort(403)

    sec = Secretaria.query.get_or_404(sec_id)
    nome_completo = (request.form.get("nome_completo") or "").strip().upper()
    cargo_oficial = (request.form.get("cargo_oficial") or "").strip()
    if not nome_completo or not cargo_oficial:
        flash("Informe o Nome Completo e o Cargo Oficial do(a) Secretário(a)/Gestor(a).", "error")
        return redirect(url_for("admin_dashboard", tab="config", sec_cfg=sec.id))

    substituir = request.form.get("substituir_gestor") == "1"
    gestor_atual = obter_gestor_ativo_secretaria(sec.id)

    if substituir and gestor_atual:
        gestor_atual.ativo = False
        gestor_atual.data_exoneracao = parse_date(request.form.get("data_exoneracao_anterior")) or datetime.utcnow().date()
        gestor_atual.ato_exoneracao = (request.form.get("ato_exoneracao_anterior") or "").strip()[:120] or None
        gestor = GestorSecretaria(
            municipio_id=sec.municipio_id,
            secretaria_id=sec.id,
            ativo=True,
        )
        db.session.add(gestor)
    elif gestor_atual:
        gestor = gestor_atual
    else:
        gestor = GestorSecretaria(
            municipio_id=sec.municipio_id,
            secretaria_id=sec.id,
            ativo=True,
        )
        db.session.add(gestor)

    gestor.tratamento = (request.form.get("tratamento") or "Sr.(a)").strip()[:20]
    gestor.nome_completo = nome_completo[:160]
    gestor.cpf = (request.form.get("cpf") or "").strip()[:20] or None
    gestor.rg = (request.form.get("rg") or "").strip()[:30] or None
    gestor.orgao_emissor_rg = (request.form.get("orgao_emissor_rg") or "").strip().upper()[:30] or None
    gestor.nacionalidade = (request.form.get("nacionalidade") or "brasileiro(a)").strip()[:60]
    gestor.estado_civil = (request.form.get("estado_civil") or "").strip()[:40] or None
    gestor.profissao_formacao = (request.form.get("profissao_formacao") or "").strip()[:120] or None
    gestor.endereco = (request.form.get("endereco") or "").strip()[:255] or None
    gestor.telefone = (request.form.get("telefone") or "").strip()[:30] or None
    gestor.email = (request.form.get("email") or "").strip()[:120] or None

    gestor.cargo_oficial = cargo_oficial[:150]
    gestor.tipo_ato_nomeacao = (request.form.get("tipo_ato_nomeacao") or "DECRETO").strip().upper()[:30]
    gestor.numero_ato_nomeacao = (request.form.get("numero_ato_nomeacao") or "").strip()[:120] or None
    gestor.data_nomeacao = parse_date(request.form.get("data_nomeacao"))
    gestor.data_posse = parse_date(request.form.get("data_posse"))
    gestor.diario_oficial_ref = (request.form.get("diario_oficial_ref") or "").strip()[:150] or None

    gestor.usar_em_relatorios = request.form.get("usar_em_relatorios") == "1"
    gestor.usar_em_contratos = request.form.get("usar_em_contratos") == "1"
    gestor.carimbo_linha1 = (request.form.get("carimbo_linha1") or "").strip()[:180] or None
    gestor.carimbo_linha2 = (request.form.get("carimbo_linha2") or "").strip()[:180] or None
    gestor.atualizado_por_id = current_user.id

    # Upload da assinatura digitalizada
    if request.form.get("remover_assinatura") == "1":
        gestor.assinatura_b64 = None
    else:
        try:
            nova_assin = contrato_template_service.validar_imagem_upload_b64(request.files.get("assinatura_file"))
            if nova_assin:
                gestor.assinatura_b64 = nova_assin
        except ValueError as exc:
            db.session.rollback()
            flash(str(exc), "error")
            return redirect(url_for("admin_dashboard", tab="config", sec_cfg=sec.id))

    # Upload do PDF/imagem do Decreto ou Portaria de Nomeação
    try:
        ato_nome, ato_mime, ato_b64 = contrato_template_service.validar_anexo_ato_b64(request.files.get("anexo_ato_file"))
        if ato_b64:
            gestor.anexo_ato_nome = ato_nome
            gestor.anexo_ato_mime = ato_mime
            gestor.anexo_ato_b64 = ato_b64
    except ValueError as exc:
        db.session.rollback()
        flash(str(exc), "error")
        return redirect(url_for("admin_dashboard", tab="config", sec_cfg=sec.id))

    # Sincroniza campos legados de Secretaria para 100% de compatibilidade retroativa
    sec.secretario_nome = gestor.nome_completo[:150]
    sec.secretario_cargo = gestor.cargo_oficial[:120]
    sec.secretario_cpf = gestor.cpf[:30] if gestor.cpf else sec.secretario_cpf
    ato_txt = contrato_template_service.formatar_ato_nomeacao(gestor)
    if ato_txt:
        sec.secretario_portaria = ato_txt[:100]

    db.session.commit()
    registrar_log(
        "SALVOU_GESTOR_SECRETARIA",
        f"{sec.nome}: {gestor.nome_completo} ({gestor.cargo_oficial}) — {ato_txt or 'sem ato'}",
        secretaria_id=sec.id,
    )
    flash(f"Dossiê do(a) Gestor(a) e assinatura oficial da {sec.nome} salvos com sucesso!", "success")
    return redirect(url_for("admin_dashboard", tab="config", sec_cfg=sec.id))


@app.route("/admin/gestor/<int:gestor_id>/ato")
@login_required
@security.require_permission("view_rh")
def admin_gestor_download_ato(gestor_id):
    gestor = GestorSecretaria.query.get_or_404(gestor_id)
    if not _pode_gerenciar_secretaria(current_user, gestor.secretaria_id):
        abort(403)
    if not gestor.anexo_ato_b64:
        abort(404)
    raw = base64.b64decode(gestor.anexo_ato_b64)
    return send_file(
        io.BytesIO(raw),
        mimetype=gestor.anexo_ato_mime or "application/pdf",
        as_attachment=False,
        download_name=gestor.anexo_ato_nome or f"ato_nomeacao_{gestor.id}.pdf",
    )


@app.route("/admin/secretaria/<int:sec_id>/modelo-contrato/salvar", methods=["POST"])
@login_required
@security.require_permission("manage_modelo_contrato")
def admin_salvar_modelo_contrato_secretaria(sec_id):
    if not _pode_gerenciar_secretaria(current_user, sec_id):
        registrar_violacao_acesso(f"Salvar modelo contrato secretaria_id={sec_id}")
        abort(403)

    sec = Secretaria.query.get_or_404(sec_id)
    modelo = ModeloContratoSecretaria.query.filter_by(secretaria_id=sec.id).first()
    if not modelo:
        modelo = ModeloContratoSecretaria(municipio_id=sec.municipio_id, secretaria_id=sec.id)
        db.session.add(modelo)

    modelo.titulo = (request.form.get("titulo") or "").strip()[:220]
    modelo.ementa = (request.form.get("ementa") or "").strip()
    modelo.preambulo = (request.form.get("preambulo") or "").strip()
    modelo.extrato_texto = (request.form.get("extrato_texto") or "").strip()
    modelo.local_assinatura_cidade = (request.form.get("local_assinatura_cidade") or "").strip()[:120]

    # Cláusulas estruturadas via JSON enviado pelo editor
    clausulas_raw = request.form.get("clausulas_json") or "[]"
    try:
        clausulas = json.loads(clausulas_raw)
        clausulas_limpas = [
            {
                "titulo": str(c.get("titulo") or "").strip(),
                "corpo": str(c.get("corpo") or "").strip(),
            }
            for c in clausulas
            if isinstance(c, dict) and (str(c.get("titulo") or "").strip() or str(c.get("corpo") or "").strip())
        ]
    except Exception:
        clausulas_limpas = []

    if not clausulas_limpas:
        flash("O modelo de contrato precisa ter ao menos uma cláusula preenchida.", "error")
        return redirect(url_for("admin_dashboard", tab="config", sec_cfg=sec.id))

    modelo.clausulas_json = json.dumps(clausulas_limpas, ensure_ascii=False)
    modelo.atualizado_por_id = current_user.id

    if request.form.get("remover_timbre") == "1":
        modelo.timbre_b64 = None
    else:
        try:
            novo_timbre = contrato_template_service.validar_imagem_upload_b64(request.files.get("timbre_file"))
            if novo_timbre:
                modelo.timbre_b64 = novo_timbre
        except ValueError as exc:
            db.session.rollback()
            flash(str(exc), "error")
            return redirect(url_for("admin_dashboard", tab="config", sec_cfg=sec.id))

    db.session.commit()
    registrar_log(
        "SALVOU_MODELO_CONTRATO_SECRETARIA",
        f"Modelo de contrato atualizado para {sec.nome} ({len(clausulas_limpas)} cláusula(s))",
        secretaria_id=sec.id,
    )
    flash(f"Modelo de contrato da {sec.nome} salvo com sucesso! Todos os novos contratos desta secretaria já usarão este texto.", "success")
    return redirect(url_for("admin_dashboard", tab="config", sec_cfg=sec.id))


@app.route("/admin/secretaria/<int:sec_id>/modelo-contrato/restaurar", methods=["POST"])
@login_required
@security.require_permission("manage_modelo_contrato")
def admin_restaurar_modelo_contrato_secretaria(sec_id):
    if not _pode_gerenciar_secretaria(current_user, sec_id):
        abort(403)
    sec = Secretaria.query.get_or_404(sec_id)
    modelo = ModeloContratoSecretaria.query.filter_by(secretaria_id=sec.id).first()
    if modelo:
        db.session.delete(modelo)
        db.session.commit()
    registrar_log("RESTAUROU_MODELO_CONTRATO", f"Modelo padrão restaurado para {sec.nome}", secretaria_id=sec.id)
    flash(f"Modelo padrão da {sec.nome} restaurado com sucesso!", "success")
    return redirect(url_for("admin_dashboard", tab="config", sec_cfg=sec.id))


@app.route("/admin/secretaria/<int:sec_id>/modelo-contrato/previa")
@login_required
@security.require_permission("view_contratos")
def admin_previa_modelo_contrato_secretaria(sec_id):
    if not _pode_gerenciar_secretaria(current_user, sec_id):
        abort(403)
    sec = Secretaria.query.get_or_404(sec_id)
    mun = db.session.get(Municipio, sec.municipio_id) if sec.municipio_id else Municipio.query.order_by(Municipio.id.asc()).first()
    gestor = obter_gestor_ativo_secretaria(sec.id)
    assin_info = obter_assinatura_oficial_secretaria(sec.id, sec.municipio_id)
    cfg_sign = ConfiguracaoGestoorSign.query.filter_by(municipio_id=mun.id).first() if mun else None

    modelo_dict = obter_modelo_contrato_efetivo(sec.id, sec.municipio_id)
    ctx_ex = contrato_template_service.contexto_exemplo_previa(sec, mun, gestor)
    modelo_render = contrato_template_service.renderizar_modelo_contrato(modelo_dict, ctx_ex)

    contrato_previa = {
        **ctx_ex,
        "id": 0,
        "versao": 1,
        "eh_previa": True,
        "status_assinatura": "PREVIA",
        "status_assinatura_label": "PRÉ-VISUALIZAÇÃO DO MODELO",
        "assinatura_secretaria_b64": assin_info.get("assinatura_b64") if assin_info.get("usar_em_contratos") else None,
        "gestor_assinatura": assin_info,
        "testemunha1_nome": (getattr(cfg_sign, "testemunha1_nome", None) or "").strip() if cfg_sign else "",
        "testemunha1_cpf": (getattr(cfg_sign, "testemunha1_cpf", None) or "").strip() if cfg_sign else "",
        "testemunha1_assinatura_b64": getattr(cfg_sign, "testemunha1_assinatura_b64", None) if cfg_sign else None,
        "testemunha2_nome": (getattr(cfg_sign, "testemunha2_nome", None) or "").strip() if cfg_sign else "",
        "testemunha2_cpf": (getattr(cfg_sign, "testemunha2_cpf", None) or "").strip() if cfg_sign else "",
        "testemunha2_assinatura_b64": getattr(cfg_sign, "testemunha2_assinatura_b64", None) if cfg_sign else None,
        "modelo_render": modelo_render,
    }
    return render_template("contrato_documento.html", contrato=contrato_previa)


# ==============================================================================
# MÓDULO: INDICADORES EDUCACIONAIS & DESEMPENHO ESCOLAR (ESCOLA × 1º–9º × PROF)
# ==============================================================================


def _resolver_secretaria_educacao_acesso(sec_id_param=None):
    """Retorna a Secretaria de Educação autorizada para o usuário logado, ou None se acesso negado."""
    if security.has_global_scope(current_user):
        if sec_id_param:
            sec = db.session.get(Secretaria, int(sec_id_param))
            if sec:
                return sec
        todas = Secretaria.query.order_by(Secretaria.id.asc()).all()
        for s in todas:
            if educacao_indicadores_service.eh_secretaria_educacao(s):
                return s
        return todas[0] if todas else None

    sec_user = getattr(current_user, "secretaria", None)
    if sec_user and educacao_indicadores_service.eh_secretaria_educacao(sec_user):
        return sec_user
    return None


def _carregar_pacote_indicadores_educacao(sec_obj, ciclo_id_param=None, componente_param="GERAL"):
    escolas = (
        LocalTrabalho.query.filter_by(secretaria_id=sec_obj.id)
        .filter((LocalTrabalho.ativa == True) | (LocalTrabalho.ativa.is_(None)))
        .order_by(LocalTrabalho.nome.asc())
        .all()
    )
    ciclos = (
        AvaliacaoEscolarCiclo.query.filter_by(secretaria_id=sec_obj.id, ativo=True)
        .order_by(AvaliacaoEscolarCiclo.ano_letivo.desc(), AvaliacaoEscolarCiclo.data_aplicacao.desc(), AvaliacaoEscolarCiclo.id.desc())
        .all()
    )
    ciclo_atual = None
    if ciclo_id_param:
        ciclo_atual = next((c for c in ciclos if c.id == int(ciclo_id_param)), None)
    if not ciclo_atual and ciclos:
        ciclo_atual = ciclos[0]

    indicadores_ciclo = (
        IndicadorAvaliacaoEscolaAno.query.filter_by(secretaria_id=sec_obj.id, ciclo_id=ciclo_atual.id).all()
        if ciclo_atual
        else []
    )
    indicadores_todos = IndicadorAvaliacaoEscolaAno.query.filter_by(secretaria_id=sec_obj.id).all()

    ano_letivo_ref = ciclo_atual.ano_letivo if ciclo_atual else datetime.now().year
    lotacoes = (
        ProfessorLotacaoPedagogica.query.filter_by(secretaria_id=sec_obj.id, ativo=True, ano_letivo=ano_letivo_ref).all()
    )
    if not lotacoes:
        lotacoes = ProfessorLotacaoPedagogica.query.filter_by(secretaria_id=sec_obj.id, ativo=True).all()

    dados = educacao_indicadores_service.construir_dashboard_indicadores(
        escolas=escolas,
        ciclos=ciclos,
        ciclo_atual=ciclo_atual,
        indicadores_ciclo=indicadores_ciclo,
        indicadores_todos_ciclos=indicadores_todos,
        lotacoes_pedagogicas=lotacoes,
        componente_filtro=componente_param or "GERAL",
    )
    return escolas, ciclos, ciclo_atual, dados


@app.route("/educacao/indicadores", methods=["GET"])
@login_required
@security.require_permission("view_indicadores_educacao")
def painel_indicadores_educacao():
    sec_id_param = request.args.get("secretaria_id", type=int)
    sec_obj = _resolver_secretaria_educacao_acesso(sec_id_param)
    if not sec_obj:
        registrar_violacao_acesso("Tentou acessar Indicadores Educacionais sem vínculo à Secretaria de Educação")
        flash("Módulo restrito à Secretaria de Educação, Prefeito e Master TI.", "error")
        return redirect(url_for("admin_dashboard"))

    ciclo_id = request.args.get("ciclo_id", type=int)
    componente = (request.args.get("componente") or "GERAL").strip().upper()
    escolas, ciclos, ciclo_atual, dados = _carregar_pacote_indicadores_educacao(sec_obj, ciclo_id, componente)

    return render_template(
        "educacao_indicadores.html",
        secretaria=sec_obj,
        escolas=escolas,
        ciclos=ciclos,
        ciclo_atual=ciclo_atual,
        dados=dados,
        tipos_avaliacao=educacao_indicadores_service.TIPOS_AVALIACAO,
        componentes_avaliacao=educacao_indicadores_service.COMPONENTES_AVALIACAO,
        anos_escolares=educacao_indicadores_service.ANOS_ESCOLARES,
        ano_atual=datetime.now().year,
    )


@app.route("/educacao/indicadores/ciclo/salvar", methods=["POST"])
@login_required
@security.require_permission("manage_indicadores_educacao")
def salvar_ciclo_avaliacao_educacao():
    sec_id_param = request.form.get("secretaria_id", type=int)
    sec_obj = _resolver_secretaria_educacao_acesso(sec_id_param)
    if not sec_obj:
        abort(403)

    nome = (request.form.get("nome") or "").strip()
    if not nome:
        flash("Informe o nome do ciclo de avaliação (ex.: 1ª Avaliação Diagnóstica 2026).", "error")
        return redirect(url_for("painel_indicadores_educacao", secretaria_id=sec_obj.id))

    ciclo_id = request.form.get("ciclo_id", type=int)
    escala = (request.form.get("escala_tipo") or "NOTA_0_10").strip().upper()
    if escala not in ("NOTA_0_10", "PERCENTUAL_0_100"):
        escala = "NOTA_0_10"

    def _pf(val, default):
        try:
            return float(str(val).replace(",", "."))
        except Exception:
            return default

    meta_def = 70.0 if escala == "PERCENTUAL_0_100" else 6.0
    aten_def = 50.0 if escala == "PERCENTUAL_0_100" else 4.5

    if ciclo_id:
        ciclo = AvaliacaoEscolarCiclo.query.filter_by(id=ciclo_id, secretaria_id=sec_obj.id).first()
        if not ciclo:
            flash("Ciclo de avaliação não encontrado.", "error")
            return redirect(url_for("painel_indicadores_educacao", secretaria_id=sec_obj.id))
    else:
        ciclo = AvaliacaoEscolarCiclo(
            municipio_id=sec_obj.municipio_id,
            secretaria_id=sec_obj.id,
            criado_por_id=current_user.id,
            ativo=True,
        )
        db.session.add(ciclo)

    ciclo.nome = nome[:160]
    ciclo.ano_letivo = request.form.get("ano_letivo", type=int) or datetime.now().year
    ciclo.tipo_avaliacao = (request.form.get("tipo_avaliacao") or "BIMESTRAL").strip().upper()[:40]
    ciclo.escala_tipo = escala
    ciclo.meta_rede = _pf(request.form.get("meta_rede"), meta_def)
    ciclo.faixa_atencao = _pf(request.form.get("faixa_atencao"), aten_def)
    ciclo.data_aplicacao = parse_date(request.form.get("data_aplicacao")) or date.today()

    db.session.commit()
    registrar_log("SALVOU_CICLO_AVALIACAO", f"{ciclo.nome} ({ciclo.ano_letivo})", secretaria_id=sec_obj.id)
    flash(f'Ciclo "{ciclo.nome}" salvo com sucesso! Agora você já pode lançar os índices por escola.', "success")
    return redirect(url_for("painel_indicadores_educacao", secretaria_id=sec_obj.id, ciclo_id=ciclo.id))


@app.route("/educacao/indicadores/ciclo/<int:ciclo_id>/excluir", methods=["POST"])
@login_required
@security.require_permission("delete_permanently")
def excluir_ciclo_avaliacao_educacao(ciclo_id):
    ciclo = AvaliacaoEscolarCiclo.query.get_or_404(ciclo_id)
    nome = ciclo.nome
    sec_id = ciclo.secretaria_id
    db.session.delete(ciclo)
    db.session.commit()
    registrar_log("EXCLUIU_CICLO_AVALIACAO", nome, nivel="WARN", secretaria_id=sec_id)
    flash(f'Ciclo "{nome}" excluído permanentemente.', "success")
    return redirect(url_for("painel_indicadores_educacao", secretaria_id=sec_id))


@app.route("/api/educacao/indicadores/grade", methods=["GET"])
@login_required
@security.require_permission("view_indicadores_educacao", api=True)
def api_grade_lancamento_educacao():
    sec_obj = _resolver_secretaria_educacao_acesso(request.args.get("secretaria_id", type=int))
    if not sec_obj:
        return jsonify({"success": False, "message": "Acesso negado."}), 403

    ciclo_id = request.args.get("ciclo_id", type=int)
    escola_id = request.args.get("local_trabalho_id", type=int)
    componente = (request.args.get("componente") or "GERAL").strip().upper()

    ciclo = AvaliacaoEscolarCiclo.query.filter_by(id=ciclo_id, secretaria_id=sec_obj.id).first()
    escola = LocalTrabalho.query.filter_by(id=escola_id, secretaria_id=sec_obj.id).first()
    if not ciclo or not escola:
        return jsonify({"success": False, "message": "Selecione um ciclo e uma escola válidos."}), 404

    anos_escola = escola.anos_ofertados_lista or educacao_indicadores_service.ANOS_ESCOLARES
    existentes = {
        int(i.ano_escolar): i
        for i in IndicadorAvaliacaoEscolaAno.query.filter_by(
            ciclo_id=ciclo.id,
            local_trabalho_id=escola.id,
            componente=componente,
        ).all()
    }
    lotacoes = ProfessorLotacaoPedagogica.query.filter_by(
        secretaria_id=sec_obj.id,
        local_trabalho_id=escola.id,
        ativo=True,
    ).all()
    profs_por_ano = {}
    for lot in lotacoes:
        if lot.funcionario and lot.funcionario.ativo is not False:
            profs_por_ano.setdefault(int(lot.ano_escolar), []).append(
                f"{lot.funcionario.nome} ({lot.disciplina or 'Geral'})"
            )

    linhas = []
    for ano in anos_escola:
        ex = existentes.get(ano)
        linhas.append(
            {
                "ano_escolar": ano,
                "ano_label": f"{ano}º Ano",
                "professores": sorted(set(profs_por_ano.get(ano, []))),
                "indice_valor": ex.indice_valor if ex else None,
                "pct_proficiente": ex.pct_proficiente if ex else None,
                "pct_abaixo_basico": ex.pct_abaixo_basico if ex else None,
                "alunos_previstos": ex.alunos_previstos if ex else None,
                "alunos_avaliados": ex.alunos_avaliados if ex else None,
                "observacao_pedagogica": (ex.observacao_pedagogica or "") if ex else "",
            }
        )

    return jsonify(
        {
            "success": True,
            "escola_nome": escola.nome,
            "anos_configurados": bool(escola.anos_ofertados_lista),
            "escala_tipo": ciclo.escala_tipo,
            "linhas": linhas,
        }
    )


@app.route("/educacao/indicadores/lancar", methods=["POST"])
@login_required
@security.require_permission("manage_indicadores_educacao")
def lancar_indicadores_educacao():
    sec_obj = _resolver_secretaria_educacao_acesso(request.form.get("secretaria_id", type=int))
    if not sec_obj:
        abort(403)

    ciclo_id = request.form.get("ciclo_id", type=int)
    escola_id = request.form.get("local_trabalho_id", type=int)
    componente = (request.form.get("componente") or "GERAL").strip().upper()[:40]

    ciclo = AvaliacaoEscolarCiclo.query.filter_by(id=ciclo_id, secretaria_id=sec_obj.id).first()
    escola = LocalTrabalho.query.filter_by(id=escola_id, secretaria_id=sec_obj.id).first()
    if not ciclo or not escola:
        flash("Ciclo ou escola inválidos para lançamento.", "error")
        return redirect(url_for("painel_indicadores_educacao", secretaria_id=sec_obj.id))

    max_val = 100.0 if ciclo.escala_tipo == "PERCENTUAL_0_100" else 10.0

    def _parse_num_opt(raw, maximo=None):
        if raw is None or str(raw).strip() == "":
            return None
        try:
            v = float(str(raw).replace(",", "."))
            if v < 0:
                v = 0.0
            if maximo is not None and v > maximo:
                v = maximo
            return round(v, 2)
        except Exception:
            return None

    def _parse_int_opt(raw):
        if raw is None or str(raw).strip() == "":
            return None
        try:
            return max(0, int(str(raw).strip()))
        except Exception:
            return None

    anos_enviados = request.form.getlist("ano_escolar[]")
    salvos = 0
    for ano_raw in anos_enviados:
        try:
            ano = int(ano_raw)
            if not (1 <= ano <= 9):
                continue
        except Exception:
            continue

        val = _parse_num_opt(request.form.get(f"indice_{ano}"), maximo=max_val)
        pct_prof = _parse_num_opt(request.form.get(f"pct_prof_{ano}"), maximo=100.0)
        pct_ab = _parse_num_opt(request.form.get(f"pct_ab_{ano}"), maximo=100.0)
        al_prev = _parse_int_opt(request.form.get(f"al_prev_{ano}"))
        al_av = _parse_int_opt(request.form.get(f"al_av_{ano}"))
        obs = (request.form.get(f"obs_{ano}") or "").strip()[:1000] or None

        reg = IndicadorAvaliacaoEscolaAno.query.filter_by(
            ciclo_id=ciclo.id,
            local_trabalho_id=escola.id,
            ano_escolar=ano,
            componente=componente,
        ).first()

        if val is None and pct_prof is None and pct_ab is None and not obs:
            if reg:
                db.session.delete(reg)
            continue

        if not reg:
            reg = IndicadorAvaliacaoEscolaAno(
                ciclo_id=ciclo.id,
                secretaria_id=sec_obj.id,
                local_trabalho_id=escola.id,
                ano_escolar=ano,
                componente=componente,
            )
            db.session.add(reg)

        reg.indice_valor = val
        reg.pct_proficiente = pct_prof
        reg.pct_abaixo_basico = pct_ab
        reg.alunos_previstos = al_prev
        reg.alunos_avaliados = al_av
        reg.observacao_pedagogica = obs
        reg.atualizado_por_id = current_user.id
        salvos += 1

    db.session.commit()
    registrar_log(
        "LANCOU_INDICADORES_ESCOLA",
        f"{escola.nome} • {ciclo.nome} ({componente}) — {salvos} ano(s)",
        secretaria_id=sec_obj.id,
    )
    flash(f'Índices de "{escola.nome}" ({salvos} ano(s)) salvos com sucesso!', "success")
    return redirect(
        url_for(
            "painel_indicadores_educacao",
            secretaria_id=sec_obj.id,
            ciclo_id=ciclo.id,
            componente=componente,
        )
    )


@app.route("/educacao/indicadores/pdf", methods=["GET"])
@login_required
@security.require_permission("view_indicadores_educacao")
def relatorio_indicadores_educacao_pdf():
    sec_obj = _resolver_secretaria_educacao_acesso(request.args.get("secretaria_id", type=int))
    if not sec_obj:
        abort(403)
    ciclo_id = request.args.get("ciclo_id", type=int)
    componente = (request.args.get("componente") or "GERAL").strip().upper()
    escolas, ciclos, ciclo_atual, dados = _carregar_pacote_indicadores_educacao(sec_obj, ciclo_id, componente)

    fuso_br = pytz.timezone("America/Sao_Paulo")
    emitido_em = datetime.now(fuso_br).strftime("%d/%m/%Y às %H:%M")

    return render_template(
        "educacao_indicadores_pdf.html",
        secretaria=sec_obj,
        ciclo_atual=ciclo_atual,
        dados=dados,
        anos_escolares=educacao_indicadores_service.ANOS_ESCOLARES,
        emitido_em=emitido_em,
        emitido_por=current_user.nome_completo or current_user.username,
        assinatura_gestor=obter_assinatura_oficial_secretaria(sec_obj.id),
    )


@app.route("/educacao/indicadores/excel", methods=["GET"])
@login_required
@security.require_permission("view_indicadores_educacao")
def exportar_indicadores_educacao_excel():
    sec_obj = _resolver_secretaria_educacao_acesso(request.args.get("secretaria_id", type=int))
    if not sec_obj:
        abort(403)
    ciclo_id = request.args.get("ciclo_id", type=int)
    componente = (request.args.get("componente") or "GERAL").strip().upper()
    _, _, ciclo_atual, dados = _carregar_pacote_indicadores_educacao(sec_obj, ciclo_id, componente)

    ciclo_nome = ciclo_atual.nome if ciclo_atual else "Sem Ciclo"
    xlsx_bytes = educacao_indicadores_service.gerar_excel_indicadores_bytes(dados, ciclo_nome, sec_obj.nome)
    stamp = datetime.now().strftime("%Y%m%d_%H%M")
    return Response(
        xlsx_bytes,
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment;filename=indicadores_educacao_{stamp}.xlsx"},
    )


# ==============================================================================
# MÓDULO: SERVIDORES POR EXERCÍCIO (ARQUIVO HISTÓRICO, DOSSIÊ, CTS E RECONTRATAÇÃO)
# ==============================================================================

def _models_exercicios():
    return {
        "Funcionario": Funcionario,
        "HistoricoVinculoExercicio": HistoricoVinculoExercicio,
        "HistoricoLotacao": HistoricoLotacao,
        "RescisaoHistorico": RescisaoHistorico,
        "ContratoGerado": ContratoGerado,
        "AssinaturaContrato": AssinaturaContrato,
        "DocumentoServidor": DocumentoServidor,
        "RegistroPonto": RegistroPonto,
        "JustificativaFalta": JustificativaFalta,
        "CertidaoTempoServico": CertidaoTempoServico,
        "Secretaria": Secretaria,
        "LocalTrabalho": LocalTrabalho,
        "Funcao": Funcao,
    }


def _extrair_filtros_exercicios():
    is_global = security.has_global_scope(current_user)
    return {
        "ano": (request.args.get("ano") or "TODOS").strip(),
        "situacao": (request.args.get("situacao") or "EXONERADOS").strip().upper(),
        "secretaria_id": (request.args.get("secretaria_id") or "").strip() if is_global else str(current_user.secretaria_id or ""),
        "local_trabalho": (request.args.get("local_trabalho") or "").strip(),
        "funcao": (request.args.get("funcao") or "").strip(),
        "tipo_vinculo": (request.args.get("tipo_vinculo") or "").strip(),
        "motivo_desligamento": (request.args.get("motivo_desligamento") or "").strip(),
        "dt_inicio_de": (request.args.get("dt_inicio_de") or "").strip(),
        "dt_fim_ate": (request.args.get("dt_fim_ate") or "").strip(),
        "busca": (request.args.get("busca") or "").strip(),
    }


@app.route("/admin/servidores_exercicio", methods=["GET"])
@login_required
@security.require_permission("view_servidores_exercicio")
def servidores_exercicio_painel():
    is_global = security.has_global_scope(current_user)
    filtros = _extrair_filtros_exercicios()

    # Garante backfill silencioso de eventuais inativos sem histórico
    try:
        exercicios_service.backfill_servidores_exonerados(db, _models_exercicios())
    except Exception:
        db.session.rollback()

    dados = exercicios_service.consultar_painel_exercicios(db, _models_exercicios(), current_user, filtros)

    secretarias = (
        Secretaria.query.order_by(Secretaria.nome).all()
        if is_global
        else Secretaria.query.filter_by(id=current_user.secretaria_id).all()
    )
    sec_rel_id = (
        int(filtros["secretaria_id"])
        if (is_global and filtros["secretaria_id"].isdigit())
        else (None if is_global else current_user.secretaria_id)
    )
    assinatura_relatorio = obter_assinatura_oficial_secretaria(sec_rel_id) if sec_rel_id else None

    fuso_br = pytz.timezone("America/Sao_Paulo")
    hoje_br = datetime.now(fuso_br).strftime("%d/%m/%Y")

    return render_template(
        "servidores_exercicio.html",
        dados=dados,
        filtros=filtros,
        secretarias=secretarias,
        is_global_scope=is_global,
        assinatura_relatorio=assinatura_relatorio,
        finalidades_certidao=exercicios_service.FINALIDADES_CERTIDAO,
        hoje_br=hoje_br,
    )


@app.route("/admin/servidores_exercicio/exportar_excel", methods=["GET"])
@login_required
@security.require_permission("view_servidores_exercicio")
def servidores_exercicio_exportar_excel():
    filtros = _extrair_filtros_exercicios()
    dados = exercicios_service.consultar_painel_exercicios(db, _models_exercicios(), current_user, filtros)

    linhas = []
    for r in dados["registros"]:
        linhas.append(
            {
                "Exercício": r["ano_exercicio"],
                "Situação": r["status"],
                "Nome Completo": r["nome"],
                "CPF": r["cpf"],
                "RG": r["rg"],
                "Secretaria": r["secretaria_nome"],
                "Escola / Local de Trabalho": r["local_trabalho_nome"],
                "Função / Cargo": r["funcao_nome"],
                "Tipo de Vínculo": r["tipo_vinculo"],
                "Jornada": r["jornada_trabalho"],
                "Data Entrada": r["dt_inicio_br"],
                "Data Saída / Término": r["dt_termino_br"],
                "Dias Trabalhados": r["dias_trabalhados"],
                "Tempo no Exercício": r["tempo_extenso"],
                "Remuneração": r["remuneracao"],
                "Remuneração (Numérico)": r["remuneracao_valor"],
                "Nº Contrato / Portaria": r["numero_portaria"],
                "Motivo do Desligamento": r["motivo_desligamento"],
                "Alerta / Quarentena até": r["impedimento_ate_br"] or "",
            }
        )

    df = pd.DataFrame(linhas) if linhas else pd.DataFrame(
        columns=[
            "Exercício", "Situação", "Nome Completo", "CPF", "RG", "Secretaria",
            "Escola / Local de Trabalho", "Função / Cargo", "Tipo de Vínculo",
            "Jornada", "Data Entrada", "Data Saída / Término", "Dias Trabalhados",
            "Tempo no Exercício", "Remuneração", "Remuneração (Numérico)",
            "Nº Contrato / Portaria", "Motivo do Desligamento", "Alerta / Quarentena até",
        ]
    )

    output = io.BytesIO()
    with pd.ExcelWriter(output, engine="xlsxwriter") as writer:
        df.to_excel(writer, index=False, sheet_name="Servidores por Exercicio")
        wb = writer.book
        ws = writer.sheets["Servidores por Exercicio"]
        hdr_fmt = wb.add_format(
            {
                "bold": True,
                "font_color": "#FFFFFF",
                "bg_color": "#0B3D2E",
                "border": 1,
                "align": "center",
                "valign": "vcenter",
            }
        )
        for idx, col in enumerate(df.columns):
            ws.write(0, idx, col, hdr_fmt)
            max_len = (
                max([len(str(col))] + [len(str(v)) for v in df[col].head(200).tolist()])
                if len(df)
                else len(str(col))
            )
            ws.set_column(idx, idx, min(max_len + 4, 48))
        ws.freeze_panes(1, 0)

    output.seek(0)
    registrar_log(
        "EXPORTAR_EXCEL_SERVIDORES_EXERCICIO",
        f"Ano={filtros['ano']} | Situação={filtros['situacao']} | Registros={len(linhas)}",
        secretaria_id=current_user.secretaria_id,
    )
    stamp = datetime.now().strftime("%Y%m%d_%H%M")
    return Response(
        output.getvalue(),
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment;filename=servidores_exercicio_{filtros['ano']}_{stamp}.xlsx"},
    )


@app.route("/admin/servidores_exercicio/servidor/<int:func_id>", methods=["GET"])
@login_required
@security.require_permission("view_servidores_exercicio")
def servidor_exercicio_dossie(func_id):
    dossie = exercicios_service.montar_dossie_servidor(db, _models_exercicios(), current_user, func_id)
    if not dossie:
        registrar_violacao_acesso(f"DossieExercicio funcionario_id={func_id}")
        flash("Servidor não encontrado ou acesso negado.", "error")
        return redirect(url_for("servidores_exercicio_painel"))

    f_obj = dossie["funcionario"]
    registrar_log(
        "CONSULTOU_DOSSIE_EXERCICIO",
        f"{f_obj.nome} (CPF: {exercicios_service.mascarar_cpf(f_obj.cpf)})",
        secretaria_id=f_obj.secretaria_id,
    )

    # Opções para modal de Recontratação rápida (isoladas pela secretaria do servidor)
    locais_recontr = (
        LocalTrabalho.query.filter_by(secretaria_id=f_obj.secretaria_id)
        .order_by(LocalTrabalho.nome.asc())
        .all()
    )
    funcoes_recontr = (
        Funcao.query.filter(
            (Funcao.secretaria_id == f_obj.secretaria_id) | (Funcao.compartilhada.is_(True))
        )
        .order_by(Funcao.nome.asc())
        .all()
    )
    ano_sugerido = max(date.today().year, int(getattr(f_obj, "ano_exercicio_atual", None) or date.today().year))

    return render_template(
        "servidor_exercicio_dossie.html",
        dossie=dossie,
        f=f_obj,
        locais_recontr=locais_recontr,
        funcoes_recontr=funcoes_recontr,
        ano_sugerido=ano_sugerido,
        finalidades_certidao=exercicios_service.FINALIDADES_CERTIDAO,
        motivos_desligamento=exercicios_service.MOTIVOS_DESLIGAMENTO,
    )


@app.route("/admin/servidores_exercicio/servidor/<int:func_id>/certidao", methods=["POST"])
@login_required
@security.require_permission("emitir_certidao_tempo_servico")
def servidor_exercicio_emitir_certidao(func_id):
    ano_raw = (request.form.get("ano_filtro") or "").strip()
    ano_filtro = int(ano_raw) if ano_raw.isdigit() else None
    finalidade = (request.form.get("finalidade") or "").strip()
    observacao = (request.form.get("observacao") or "").strip()

    cert, erro = exercicios_service.emitir_certidao_tempo_servico(
        db=db,
        models=_models_exercicios(),
        user=current_user,
        func_id=func_id,
        ano_filtro=ano_filtro,
        finalidade=finalidade,
        observacao=observacao,
    )
    if erro or not cert:
        flash(erro or "Não foi possível emitir a Certidão de Tempo de Serviço.", "error")
        return redirect(url_for("servidor_exercicio_dossie", func_id=func_id))

    registrar_log(
        "EMITIU_CERTIDAO_TEMPO_SERVICO",
        f"CTS {cert.numero_certidao} ({cert.codigo_validacao}) | {cert.nome_servidor} | {cert.tempo_extenso}",
        secretaria_id=cert.secretaria_id,
    )
    return redirect(url_for("servidor_exercicio_ver_certidao", cert_id=cert.id))


@app.route("/admin/servidores_exercicio/certidao/<int:cert_id>", methods=["GET"])
@login_required
@security.require_permission("view_servidores_exercicio")
def servidor_exercicio_ver_certidao(cert_id):
    cert = db.session.get(CertidaoTempoServico, cert_id)
    if not cert:
        flash("Certidão não encontrada.", "error")
        return redirect(url_for("servidores_exercicio_painel"))
    if not security.can_access_record(current_user, cert):
        registrar_violacao_acesso(f"CertidaoTempoServico id={cert_id}")
        abort(403)

    try:
        periodos = json.loads(cert.periodos_json or "[]")
    except Exception:
        periodos = []

    validar_url = url_for("validar_documento", codigo=cert.codigo_validacao, _external=True)
    qrcode_uri = None
    try:
        qrcode_uri = gestoor_sign_pdf.gerar_qrcode_data_uri(validar_url)
    except Exception:
        qrcode_uri = None

    sec_obj = db.session.get(Secretaria, cert.secretaria_id) if cert.secretaria_id else None
    mun_obj = db.session.get(Municipio, sec_obj.municipio_id) if (sec_obj and sec_obj.municipio_id) else Municipio.query.first()
    assinatura_gestor = obter_assinatura_oficial_secretaria(cert.secretaria_id) if cert.secretaria_id else None

    fuso_br = pytz.timezone("America/Sao_Paulo")
    emitido_br = pytz.utc.localize(cert.emitido_em).astimezone(fuso_br) if cert.emitido_em else datetime.now(fuso_br)

    return render_template(
        "certidao_tempo_servico.html",
        cert=cert,
        periodos=periodos,
        secretaria=sec_obj,
        municipio=mun_obj,
        assinatura_gestor=assinatura_gestor,
        validar_url=validar_url,
        qrcode_uri=qrcode_uri,
        emitido_br=emitido_br,
    )


@app.route("/admin/servidores_exercicio/servidor/<int:func_id>/recontratar", methods=["POST"])
@login_required
@security.require_permission("recontratar_servidor_exercicio")
def servidor_exercicio_recontratar(func_id):
    ok, msg, meta = exercicios_service.recontratar_servidor_novo_exercicio(
        db=db,
        models=_models_exercicios(),
        user=current_user,
        func_id=func_id,
        dados=request.form.to_dict(),
    )
    if not ok:
        flash(msg, "error")
        return redirect(url_for("servidor_exercicio_dossie", func_id=func_id))

    f_obj = db.session.get(Funcionario, func_id)
    detalhe = f"{f_obj.nome if f_obj else func_id} -> Exercício {meta.get('ano_exercicio')}"
    if meta and meta.get("com_quebra_impedimento"):
        detalhe += f" [COM QUEBRA DE IMPEDIMENTO: {meta.get('justificativa_impedimento')}]"
    registrar_log(
        "RECONTRATOU_SERVIDOR_EXERCICIO",
        detalhe,
        secretaria_id=f_obj.secretaria_id if f_obj else current_user.secretaria_id,
        nivel="WARNING" if (meta and meta.get("com_quebra_impedimento")) else "INFO",
    )
    flash(msg, "success")
    return redirect(url_for("servidor_exercicio_dossie", func_id=func_id))


@app.route("/admin/servidores_exercicio/servidor/<int:func_id>/observacao_rh", methods=["POST"])
@login_required
@security.require_permission("view_restricao_rh")
def servidor_exercicio_salvar_observacao_rh(func_id):
    hist_id = request.form.get("hist_id", type=int)
    h = db.session.get(HistoricoVinculoExercicio, hist_id) if hist_id else None
    if not h or h.funcionario_id != func_id or not security.can_access_record(current_user, h):
        registrar_violacao_acesso(f"ObsRH hist_id={hist_id} func_id={func_id}")
        flash("Registro histórico não encontrado ou acesso negado.", "error")
        return redirect(url_for("servidor_exercicio_dossie", func_id=func_id))

    obs_rh = (request.form.get("observacao_restrita_rh") or "").strip() or None
    imp_ate = parse_date(request.form.get("impedimento_recontratacao_ate"))
    motivo_imp = (request.form.get("motivo_impedimento") or "").strip() or None

    h.observacao_restrita_rh = obs_rh
    h.impedimento_recontratacao_ate = imp_ate
    h.motivo_impedimento = motivo_imp
    db.session.commit()

    f_obj = db.session.get(Funcionario, func_id)
    registrar_log(
        "ATUALIZOU_ALERTA_RH_EXERCICIO",
        f"{f_obj.nome if f_obj else func_id} (Exercício {h.ano_exercicio}) | Quarentena até: {exercicios_service.formatar_data_br(imp_ate) if imp_ate else 'Nenhuma'}",
        secretaria_id=h.secretaria_id,
    )
    flash("Observação restrita de RH / alerta de quarentena atualizado com sucesso.", "success")
    return redirect(url_for("servidor_exercicio_dossie", func_id=func_id))


# === APENAS UM BLOCO DE EXECUÇÃO NO FINAL DO ARQUIVO ===
# --- 1. EXECUTA TANTO LOCALMENTE QUANTO NO RAILWAY (GUNICORN) ---
with app.app_context():
    db.create_all()
    atualizar_schema()
    create_admin()

# --- 2. EXECUTA APENAS NO SEU COMPUTADOR (LOCAL) ---
if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0")