"""
Módulo Servidores por Exercício — Serviço de Regra de Negócio (RH Setor Público)
================================================================================
Fornece:
- Snapshot automático e imutável de vínculos no ato da rescisão / exoneração.
- Backfill retroativo para servidores já inativados antes da criação do módulo.
- Consulta avançada multi-exercício com isolamento multi-secretarias (RBAC).
- Indicadores gerenciais e comparativo ano a ano (rotatividade por escola/função).
- Dossiê histórico completo (linha do tempo por CPF, movimentações, documentos,
  frequência/atestados, certidões emitidas e alertas/quarentena restritos do RH).
- Emissão de Certidão de Tempo de Serviço (CTS) com cálculo de anos/meses/dias,
  numeração sequencial anual, hash SHA-256 e código de validação por QR Code.
- Recontratação / reativação rápida para novo exercício preservando 100% do
  histórico anterior congelado e validando alertas de quarentena/impedimento.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from collections import defaultdict
from datetime import date, datetime
from typing import Any, Dict, List, Optional, Tuple

import security


MOTIVOS_DESLIGAMENTO: List[str] = [
    "Encerramento de Exercício / Término de Contrato",
    "Exoneração a Pedido",
    "Rescisão por Iniciativa da Administração",
    "Aposentadoria",
    "Falecimento",
    "Cessão / Transferência",
    "Outros",
]

FINALIDADES_CERTIDAO: List[str] = [
    "Fins Previdenciários (INSS / RPPS)",
    "Processo Seletivo / Prova de Títulos",
    "Averbação de Tempo de Serviço",
    "Fins Comprobatórios Gerais",
]


def normalizar_cpf_limpo(cpf: Optional[str]) -> str:
    return re.sub(r"\D", "", cpf or "")


def mascarar_cpf(cpf: Optional[str]) -> str:
    digits = normalizar_cpf_limpo(cpf)
    if len(digits) == 11:
        return f"***.{digits[3:6]}.{digits[6:9]}-**"
    return cpf or "---"


def formatar_data_br(d: Optional[date]) -> str:
    if not d:
        return "---"
    return d.strftime("%d/%m/%Y")


def formatar_brl(valor: Optional[float]) -> str:
    try:
        v = float(valor or 0.0)
    except (TypeError, ValueError):
        v = 0.0
    s = f"{v:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")
    return f"R$ {s}"


def parse_date_iso(valor: Optional[str]) -> Optional[date]:
    if not valor:
        return None
    s = str(valor).strip()
    if not s:
        return None
    for fmt in ("%Y-%m-%d", "%d/%m/%Y"):
        try:
            return datetime.strptime(s[:10], fmt).date()
        except ValueError:
            continue
    return None


def calcular_dias_periodo(
    dt_inicio: Optional[date],
    dt_termino: Optional[date],
    usar_hoje_se_aberto: bool = False,
) -> int:
    if not dt_inicio:
        return 0
    fim = dt_termino
    if not fim:
        if usar_hoje_se_aberto:
            fim = date.today()
        else:
            return 0
    if fim < dt_inicio:
        return 0
    return (fim - dt_inicio).days + 1


def formatar_tempo_extenso(total_dias: int) -> str:
    dias_rest = max(0, int(total_dias or 0))
    if dias_rest == 0:
        return "0 dias"
    anos = dias_rest // 365
    resto = dias_rest % 365
    meses = resto // 30
    dias = resto % 30

    partes: List[str] = []
    if anos > 0:
        partes.append(f"{anos} {'ano' if anos == 1 else 'anos'}")
    if meses > 0:
        partes.append(f"{meses} {'mês' if meses == 1 else 'meses'}")
    if dias > 0 or not partes:
        partes.append(f"{dias} {'dia' if dias == 1 else 'dias'}")

    if len(partes) == 1:
        return partes[0]
    if len(partes) == 2:
        return f"{partes[0]} e {partes[1]}"
    return f"{partes[0]}, {partes[1]} e {partes[2]}"


def calcular_tempo_consolidado(
    intervalos: List[Tuple[Optional[date], Optional[date]]],
    usar_hoje_se_aberto: bool = False,
) -> Dict[str, Any]:
    """
    Consolida períodos mesclando intervalos sobrepostos para evitar dupla contagem
    de dias trabalhados (padrão previdenciário/administrativo).
    """
    validos: List[Tuple[date, date]] = []
    total_bruto = 0
    hoje = date.today()

    for ini, fim in intervalos:
        if not ini:
            continue
        efetivo_fim = fim or (hoje if usar_hoje_se_aberto else None)
        if not efetivo_fim or efetivo_fim < ini:
            continue
        total_bruto += (efetivo_fim - ini).days + 1
        validos.append((ini, efetivo_fim))

    if not validos:
        return {
            "total_dias": 0,
            "total_bruto_dias": 0,
            "tempo_extenso": "0 dias",
            "anos": 0,
            "meses": 0,
            "dias": 0,
        }

    validos.sort(key=lambda x: (x[0], x[1]))
    mesclados: List[Tuple[date, date]] = [validos[0]]
    for ini, fim in validos[1:]:
        ult_ini, ult_fim = mesclados[-1]
        if ini <= ult_fim or (ini - ult_fim).days == 1:
            mesclados[-1] = (ult_ini, max(ult_fim, fim))
        else:
            mesclados.append((ini, fim))

    total_liquido = sum((f - i).days + 1 for i, f in mesclados)
    anos = total_liquido // 365
    resto = total_liquido % 365
    meses = resto // 30
    dias = resto % 30

    return {
        "total_dias": total_liquido,
        "total_bruto_dias": total_bruto,
        "tempo_extenso": formatar_tempo_extenso(total_liquido),
        "anos": anos,
        "meses": meses,
        "dias": dias,
    }


def registrar_snapshot_rescisao(
    db,
    models: Dict[str, Any],
    funcionario,
    dt_inicio: Optional[date],
    dt_saida: Optional[date],
    user_id: Optional[int] = None,
    rescisao_id: Optional[int] = None,
    motivo_desligamento: Optional[str] = None,
    observacao_restrita_rh: Optional[str] = None,
    impedimento_recontratacao_ate: Optional[date] = None,
    motivo_impedimento: Optional[str] = None,
):
    """
    Registra (ou encerra) o vínculo do servidor em HistoricoVinculoExercicio com
    status='EXONERADO' no momento da rescisão, preservando um snapshot fiel do
    cargo, escola, remuneração, portaria e período daquele exercício.
    """
    HistoricoVinculoExercicio = models["HistoricoVinculoExercicio"]

    dt_ini_efet = dt_inicio or funcionario.dt_inicio
    dt_sai_efet = dt_saida or funcionario.dt_termino or date.today()
    ano_ex = (
        dt_sai_efet.year
        if dt_sai_efet
        else (
            dt_ini_efet.year
            if dt_ini_efet
            else int(getattr(funcionario, "ano_exercicio_atual", None) or date.today().year)
        )
    )

    sal_val = float(getattr(funcionario, "remuneracao_valor", 0.0) or 0.0)
    if sal_val <= 0 and funcionario.remuneracao:
        try:
            sal_val = float(security.parse_remuneracao_float(funcionario.remuneracao))
        except Exception:
            sal_val = 0.0
    grat_val = float(getattr(funcionario, "gratificacao_valor", 0.0) or 0.0)

    motivo_limpo = (motivo_desligamento or "").strip() or MOTIVOS_DESLIGAMENTO[0]
    obs_restrita = (observacao_restrita_rh or "").strip() or None
    motivo_imp = (motivo_impedimento or "").strip() or None

    # Se existir um registro ATIVO para esse mesmo servidor/exercício, encerra-o;
    # se já houver um registro EXONERADO diferente (ex.: 2 contratos no mesmo ano), cria um novo para preservar integridade!
    reg = (
        HistoricoVinculoExercicio.query.filter_by(
            funcionario_id=funcionario.id,
            ano_exercicio=ano_ex,
            status="ATIVO",
        )
        .order_by(HistoricoVinculoExercicio.id.desc())
        .first()
    )

    if not reg:
        # Evita duplicar se já existir um EXONERADO idêntico (mesmo rescisao_id ou mesmas datas)
        if rescisao_id:
            reg = HistoricoVinculoExercicio.query.filter_by(
                funcionario_id=funcionario.id,
                rescisao_id=rescisao_id,
            ).first()
        if not reg:
            reg = HistoricoVinculoExercicio(
                funcionario_id=funcionario.id,
                secretaria_id=funcionario.secretaria_id,
                ano_exercicio=ano_ex,
                criado_por_id=user_id,
            )
            db.session.add(reg)

    reg.secretaria_id = funcionario.secretaria_id
    reg.funcao_nome = funcionario.funcao.nome if funcionario.funcao else "N/A"
    reg.local_trabalho_nome = (
        funcionario.local_trabalho.nome
        if funcionario.local_trabalho
        else (funcionario.lotacao or "Não Definido")
    )
    reg.tipo_vinculo = funcionario.tipo_vinculo or "Contratado"
    reg.jornada_trabalho = funcionario.jornada_trabalho or "Não Definida"
    reg.remuneracao = funcionario.remuneracao or (formatar_brl(sal_val) if sal_val > 0 else "---")
    reg.remuneracao_valor = sal_val
    reg.gratificacao_valor = grat_val
    reg.dt_inicio = dt_ini_efet
    reg.dt_termino = dt_sai_efet
    reg.numero_portaria = getattr(funcionario, "numero_portaria", None) or funcionario.num_vinculo
    reg.data_portaria = getattr(funcionario, "data_portaria", None)
    reg.status = "EXONERADO"
    reg.motivo_desligamento = motivo_limpo
    if rescisao_id:
        reg.rescisao_id = rescisao_id
    reg.observacao = f"Encerramento/Rescisão em {formatar_data_br(dt_sai_efet)} ({motivo_limpo})"
    if obs_restrita is not None:
        reg.observacao_restrita_rh = obs_restrita
    if impedimento_recontratacao_ate is not None:
        reg.impedimento_recontratacao_ate = impedimento_recontratacao_ate
    if motivo_imp is not None:
        reg.motivo_impedimento = motivo_imp

    return reg


def backfill_servidores_exonerados(db, models: Dict[str, Any]) -> int:
    """
    Garante que todos os servidores já inativados (ativo=False) antes da criação
    deste módulo tenham seu snapshot histórico em HistoricoVinculoExercicio,
    e vincula RescisaoHistorico.funcionario_id / ano_exercicio / local_trabalho.
    """
    Funcionario = models["Funcionario"]
    HistoricoVinculoExercicio = models["HistoricoVinculoExercicio"]
    RescisaoHistorico = models["RescisaoHistorico"]

    criados = 0

    # 1. Preenche funcionario_id / ano_exercicio em RescisaoHistorico órfãs
    rescisoes_sem_func = RescisaoHistorico.query.filter(
        (RescisaoHistorico.funcionario_id.is_(None))
        | (RescisaoHistorico.ano_exercicio.is_(None))
    ).all()
    if rescisoes_sem_func:
        for rh in rescisoes_sem_func:
            if not rh.funcionario_id and rh.cpf:
                cpf_c = normalizar_cpf_limpo(rh.cpf)
                f_match = (
                    Funcionario.query.filter_by(cpf_limpo=cpf_c)
                    .order_by(Funcionario.id.desc())
                    .first()
                )
                if f_match:
                    rh.funcionario_id = f_match.id
                    if not rh.local_trabalho:
                        rh.local_trabalho = (
                            f_match.local_trabalho.nome
                            if f_match.local_trabalho
                            else (f_match.lotacao or None)
                        )
            if not rh.ano_exercicio:
                dt_ref = rh.data_saida or rh.data_inicio or (rh.data_geracao.date() if rh.data_geracao else date.today())
                rh.ano_exercicio = dt_ref.year
            if not rh.motivo_desligamento:
                rh.motivo_desligamento = MOTIVOS_DESLIGAMENTO[0]
        db.session.commit()

    # 2. Cria snapshot em HistoricoVinculoExercicio para servidores inativos sem registro EXONERADO/ENCERRADO
    inativos = Funcionario.query.filter(Funcionario.ativo.is_(False)).all()
    for f in inativos:
        ja_existe = (
            HistoricoVinculoExercicio.query.filter(
                HistoricoVinculoExercicio.funcionario_id == f.id,
                HistoricoVinculoExercicio.status.in_(["EXONERADO", "ENCERRADO"]),
            ).first()
        )
        if ja_existe:
            continue

        # Tenta localizar a rescisão mais recente desse servidor
        resc = (
            RescisaoHistorico.query.filter_by(funcionario_id=f.id)
            .order_by(RescisaoHistorico.data_saida.desc(), RescisaoHistorico.id.desc())
            .first()
        )
        if not resc and f.cpf:
            resc = (
                RescisaoHistorico.query.filter_by(cpf=f.cpf)
                .order_by(RescisaoHistorico.data_saida.desc(), RescisaoHistorico.id.desc())
                .first()
            )

        dt_ini = (resc.data_inicio if resc and resc.data_inicio else None) or f.dt_inicio
        dt_sai = (resc.data_saida if resc and resc.data_saida else None) or f.dt_termino or (
            resc.data_geracao.date() if resc and resc.data_geracao else date.today()
        )

        registrar_snapshot_rescisao(
            db=db,
            models=models,
            funcionario=f,
            dt_inicio=dt_ini,
            dt_saida=dt_sai,
            user_id=None,
            rescisao_id=resc.id if resc else None,
            motivo_desligamento=(resc.motivo_desligamento if resc and resc.motivo_desligamento else MOTIVOS_DESLIGAMENTO[0]),
            observacao_restrita_rh=(resc.observacao_restrita_rh if resc else None),
            impedimento_recontratacao_ate=(resc.impedimento_recontratacao_ate if resc else None),
        )
        criados += 1

    if criados > 0:
        db.session.commit()

    return criados


def _construir_item_historico(
    h,
    funcionario,
    secretaria_nome: str,
    qtd_exercicios_cpf: int,
    hoje: date,
) -> Dict[str, Any]:
    dt_ini = h.dt_inicio
    dt_fim = h.dt_termino
    eh_ativo = (h.status or "").upper() == "ATIVO"
    dias = calcular_dias_periodo(dt_ini, dt_fim, usar_hoje_se_aberto=eh_ativo)
    sal_val = float(h.remuneracao_valor or 0.0)
    if sal_val <= 0 and h.remuneracao:
        try:
            sal_val = float(security.parse_remuneracao_float(h.remuneracao))
        except Exception:
            sal_val = 0.0

    imp_ate = getattr(h, "impedimento_recontratacao_ate", None)
    imp_ativo = bool(imp_ate and imp_ate >= hoje)
    obs_rh = getattr(h, "observacao_restrita_rh", None) or ""
    motivo_imp = getattr(h, "motivo_impedimento", None) or ""

    return {
        "hist_id": h.id,
        "funcionario_id": h.funcionario_id,
        "secretaria_id": h.secretaria_id,
        "secretaria_nome": secretaria_nome,
        "ano_exercicio": int(h.ano_exercicio),
        "nome": funcionario.nome if funcionario else "Servidor Removido",
        "cpf": funcionario.cpf if funcionario else "---",
        "cpf_limpo": normalizar_cpf_limpo(funcionario.cpf if funcionario else ""),
        "cpf_mascarado": mascarar_cpf(funcionario.cpf if funcionario else ""),
        "rg": (funcionario.rg or "---") if funcionario else "---",
        "telefone": (funcionario.telefone or "---") if funcionario else "---",
        "email": (funcionario.email or "---") if funcionario else "---",
        "data_nasc_br": formatar_data_br(funcionario.data_nasc) if funcionario and funcionario.data_nasc else "---",
        "escolaridade": (funcionario.escolaridade or "Não Informada") if funcionario else "Não Informada",
        "funcao_nome": h.funcao_nome or (funcionario.funcao.nome if funcionario and funcionario.funcao else "Não Definido"),
        "local_trabalho_nome": h.local_trabalho_nome or (
            funcionario.local_trabalho.nome
            if funcionario and funcionario.local_trabalho
            else (funcionario.lotacao if funcionario and funcionario.lotacao else "Não Definido")
        ),
        "tipo_vinculo": h.tipo_vinculo or (funcionario.tipo_vinculo if funcionario else "Não Definido"),
        "jornada_trabalho": h.jornada_trabalho or (funcionario.jornada_trabalho if funcionario else "Não Definida"),
        "remuneracao": h.remuneracao or (formatar_brl(sal_val) if sal_val > 0 else "---"),
        "remuneracao_valor": sal_val,
        "gratificacao_valor": float(h.gratificacao_valor or 0.0),
        "dt_inicio": dt_ini,
        "dt_termino": dt_fim,
        "dt_inicio_br": formatar_data_br(dt_ini),
        "dt_termino_br": formatar_data_br(dt_fim) if dt_fim else ("EM VIGÊNCIA" if eh_ativo else "INDET."),
        "dt_inicio_iso": dt_ini.strftime("%Y-%m-%d") if dt_ini else "",
        "dt_termino_iso": dt_fim.strftime("%Y-%m-%d") if dt_fim else "",
        "dias_trabalhados": dias,
        "tempo_extenso": formatar_tempo_extenso(dias),
        "numero_portaria": h.numero_portaria or "---",
        "status": (h.status or "EXONERADO").upper(),
        "motivo_desligamento": getattr(h, "motivo_desligamento", None) or (
            "Vínculo Ativo" if eh_ativo else MOTIVOS_DESLIGAMENTO[0]
        ),
        "rescisao_id": getattr(h, "rescisao_id", None),
        "observacao": h.observacao or "",
        "observacao_restrita_rh": obs_rh,
        "impedimento_recontratacao_ate": imp_ate,
        "impedimento_ate_br": formatar_data_br(imp_ate) if imp_ate else "",
        "motivo_impedimento": motivo_imp,
        "impedimento_ativo": imp_ativo,
        "tem_alerta_rh": bool(imp_ativo or obs_rh),
        "ativo_hoje": bool(funcionario and (funcionario.ativo is True or funcionario.ativo is None)),
        "qtd_exercicios_cpf": qtd_exercicios_cpf,
        "origem": "HISTORICO",
    }


def _construir_item_ativo_virtual(
    f,
    secretaria_nome: str,
    qtd_exercicios_cpf: int,
    hoje: date,
) -> Dict[str, Any]:
    ano_ex = int(getattr(f, "ano_exercicio_atual", None) or (f.dt_inicio.year if f.dt_inicio else hoje.year))
    dias = calcular_dias_periodo(f.dt_inicio, f.dt_termino, usar_hoje_se_aberto=True)
    sal_val = float(getattr(f, "remuneracao_valor", 0.0) or 0.0)
    if sal_val <= 0 and f.remuneracao:
        try:
            sal_val = float(security.parse_remuneracao_float(f.remuneracao))
        except Exception:
            sal_val = 0.0

    return {
        "hist_id": None,
        "funcionario_id": f.id,
        "secretaria_id": f.secretaria_id,
        "secretaria_nome": secretaria_nome,
        "ano_exercicio": ano_ex,
        "nome": f.nome,
        "cpf": f.cpf or "---",
        "cpf_limpo": normalizar_cpf_limpo(f.cpf),
        "cpf_mascarado": mascarar_cpf(f.cpf),
        "rg": f.rg or "---",
        "telefone": f.telefone or "---",
        "email": f.email or "---",
        "data_nasc_br": formatar_data_br(f.data_nasc) if f.data_nasc else "---",
        "escolaridade": f.escolaridade or "Não Informada",
        "funcao_nome": f.funcao.nome if f.funcao else "Não Definido",
        "local_trabalho_nome": f.local_trabalho.nome if f.local_trabalho else (f.lotacao or "Não Definido"),
        "tipo_vinculo": f.tipo_vinculo or "Não Definido",
        "jornada_trabalho": f.jornada_trabalho or "Não Definida",
        "remuneracao": f.remuneracao or (formatar_brl(sal_val) if sal_val > 0 else "---"),
        "remuneracao_valor": sal_val,
        "gratificacao_valor": float(getattr(f, "gratificacao_valor", 0.0) or 0.0),
        "dt_inicio": f.dt_inicio,
        "dt_termino": f.dt_termino,
        "dt_inicio_br": formatar_data_br(f.dt_inicio),
        "dt_termino_br": formatar_data_br(f.dt_termino) if f.dt_termino else "EM VIGÊNCIA",
        "dt_inicio_iso": f.dt_inicio.strftime("%Y-%m-%d") if f.dt_inicio else "",
        "dt_termino_iso": f.dt_termino.strftime("%Y-%m-%d") if f.dt_termino else "",
        "dias_trabalhados": dias,
        "tempo_extenso": formatar_tempo_extenso(dias),
        "numero_portaria": getattr(f, "numero_portaria", None) or f.num_vinculo or "---",
        "status": "ATIVO",
        "motivo_desligamento": "Vínculo Ativo",
        "rescisao_id": None,
        "observacao": "Vínculo ativo vigente na Base de Dados",
        "observacao_restrita_rh": "",
        "impedimento_recontratacao_ate": None,
        "impedimento_ate_br": "",
        "motivo_impedimento": "",
        "impedimento_ativo": False,
        "tem_alerta_rh": False,
        "ativo_hoje": True,
        "qtd_exercicios_cpf": qtd_exercicios_cpf,
        "origem": "ATIVO_ATUAL",
    }


def consultar_painel_exercicios(
    db,
    models: Dict[str, Any],
    user,
    filtros: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Consulta consolidada do módulo Servidores por Exercício com:
    - Isolamento multi-secretarias / multi-tenant (security.scope_query).
    - Filtros combinados (exercício, situação, secretaria, escola, função, vínculo,
      motivo do desligamento, período entrada/saída, busca nome/CPF).
    - Indicadores gerenciais e comparativo ano a ano.
    """
    Funcionario = models["Funcionario"]
    HistoricoVinculoExercicio = models["HistoricoVinculoExercicio"]
    Secretaria = models["Secretaria"]

    hoje = date.today()
    is_global = security.has_global_scope(user)

    sec_map = {s.id: s.nome for s in Secretaria.query.all()}

    # Carrega todos os históricos no escopo do usuário (para indicadores + opções de filtro)
    hist_q = security.scope_query(HistoricoVinculoExercicio.query, HistoricoVinculoExercicio, user)
    if is_global and filtros.get("secretaria_id") and str(filtros["secretaria_id"]).isdigit():
        hist_q = hist_q.filter(HistoricoVinculoExercicio.secretaria_id == int(filtros["secretaria_id"]))
    todos_hist = hist_q.order_by(
        HistoricoVinculoExercicio.ano_exercicio.desc(),
        HistoricoVinculoExercicio.dt_termino.desc(),
        HistoricoVinculoExercicio.id.desc(),
    ).all()

    # Carrega funcionários ativos no escopo (para comparativo e modo TODOS/ATIVOS)
    ativos_q = security.scope_query(
        Funcionario.query.filter((Funcionario.ativo.is_(True)) | (Funcionario.ativo.is_(None))),
        Funcionario,
        user,
    )
    if is_global and filtros.get("secretaria_id") and str(filtros["secretaria_id"]).isdigit():
        ativos_q = ativos_q.filter(Funcionario.secretaria_id == int(filtros["secretaria_id"]))
    todos_ativos = ativos_q.order_by(Funcionario.nome.asc()).all()

    # Mapeia funcionários referenciados no histórico
    func_ids_hist = {h.funcionario_id for h in todos_hist if h.funcionario_id}
    funcs_map: Dict[int, Any] = {f.id: f for f in todos_ativos}
    faltantes = func_ids_hist - set(funcs_map.keys())
    if faltantes:
        for f in Funcionario.query.filter(Funcionario.id.in_(list(faltantes))).all():
            funcs_map[f.id] = f

    # Conta quantos exercícios distintos cada CPF já teve no sistema (no escopo)
    exercicios_por_cpf: Dict[str, set] = defaultdict(set)
    chaves_hist_ativas = set()
    for h in todos_hist:
        f_obj = funcs_map.get(h.funcionario_id)
        cpf_c = normalizar_cpf_limpo(f_obj.cpf if f_obj else "")
        if cpf_c:
            exercicios_por_cpf[cpf_c].add(int(h.ano_exercicio))
        if (h.status or "").upper() == "ATIVO":
            chaves_hist_ativas.add((h.funcionario_id, int(h.ano_exercicio)))

    for f in todos_ativos:
        ano_f = int(getattr(f, "ano_exercicio_atual", None) or (f.dt_inicio.year if f.dt_inicio else hoje.year))
        cpf_c = normalizar_cpf_limpo(f.cpf)
        if cpf_c:
            exercicios_por_cpf[cpf_c].add(ano_f)

    # Monta universo completo (Históricos + Ativos atuais ainda não espelhados como ATIVO no histórico)
    universo: List[Dict[str, Any]] = []
    for h in todos_hist:
        f_obj = funcs_map.get(h.funcionario_id)
        cpf_c = normalizar_cpf_limpo(f_obj.cpf if f_obj else "")
        item = _construir_item_historico(
            h=h,
            funcionario=f_obj,
            secretaria_nome=sec_map.get(h.secretaria_id, "Não Definida"),
            qtd_exercicios_cpf=max(1, len(exercicios_por_cpf.get(cpf_c, set()))),
            hoje=hoje,
        )
        universo.append(item)

    for f in todos_ativos:
        ano_f = int(getattr(f, "ano_exercicio_atual", None) or (f.dt_inicio.year if f.dt_inicio else hoje.year))
        if (f.id, ano_f) in chaves_hist_ativas:
            continue
        cpf_c = normalizar_cpf_limpo(f.cpf)
        item = _construir_item_ativo_virtual(
            f=f,
            secretaria_nome=sec_map.get(f.secretaria_id, "Não Definida"),
            qtd_exercicios_cpf=max(1, len(exercicios_por_cpf.get(cpf_c, set()))),
            hoje=hoje,
        )
        universo.append(item)

    # Opções dinâmicas de filtro + Comparativo ano a ano
    anos_set = set()
    locais_set = set()
    funcoes_set = set()
    vinculos_set = set()
    comparativo_map: Dict[int, Dict[str, Any]] = {}

    for it in universo:
        ano_i = it["ano_exercicio"]
        anos_set.add(ano_i)
        if it["local_trabalho_nome"] and it["local_trabalho_nome"] != "Não Definido":
            locais_set.add(it["local_trabalho_nome"])
        if it["funcao_nome"] and it["funcao_nome"] not in ("Não Definido", "N/A"):
            funcoes_set.add(it["funcao_nome"])
        if it["tipo_vinculo"] and it["tipo_vinculo"] != "Não Definido":
            vinculos_set.add(it["tipo_vinculo"])

        if ano_i not in comparativo_map:
            comparativo_map[ano_i] = {
                "ano": ano_i,
                "total": 0,
                "exonerados": 0,
                "ativos": 0,
                "encerrados": 0,
                "folha_exonerados": 0.0,
                "cpfs": set(),
            }
        c = comparativo_map[ano_i]
        c["total"] += 1
        if it["cpf_limpo"]:
            c["cpfs"].add(it["cpf_limpo"])
        st = it["status"]
        if st == "EXONERADO":
            c["exonerados"] += 1
            c["folha_exonerados"] += it["remuneracao_valor"]
        elif st == "ATIVO":
            c["ativos"] += 1
        else:
            c["encerrados"] += 1

    anos_disponiveis = sorted(anos_set, reverse=True)
    if hoje.year not in anos_disponiveis:
        anos_disponiveis.insert(0, hoje.year)

    comparativo_anos = []
    for ano_k in sorted(comparativo_map.keys()):
        c = comparativo_map[ano_k]
        comparativo_anos.append(
            {
                "ano": ano_k,
                "total": c["total"],
                "cpfs_unicos": len(c["cpfs"]),
                "exonerados": c["exonerados"],
                "encerrados": c["encerrados"],
                "ativos": c["ativos"],
                "folha_exonerados": round(c["folha_exonerados"], 2),
                "folha_exonerados_brl": formatar_brl(c["folha_exonerados"]),
            }
        )

    # Aplica filtros do usuário
    ano_filtro = str(filtros.get("ano") or "TODOS").strip()
    situacao = str(filtros.get("situacao") or "EXONERADOS").strip().upper()
    local_filtro = (filtros.get("local_trabalho") or "").strip().upper()
    funcao_filtro = (filtros.get("funcao") or "").strip().upper()
    vinculo_filtro = (filtros.get("tipo_vinculo") or "").strip().upper()
    motivo_filtro = (filtros.get("motivo_desligamento") or "").strip().upper()
    dt_ini_de = parse_date_iso(filtros.get("dt_inicio_de"))
    dt_fim_ate = parse_date_iso(filtros.get("dt_fim_ate"))
    busca = (filtros.get("busca") or "").strip().upper()
    busca_digits = normalizar_cpf_limpo(busca)

    filtrados: List[Dict[str, Any]] = []
    for it in universo:
        if ano_filtro != "TODOS" and ano_filtro.isdigit():
            if it["ano_exercicio"] != int(ano_filtro):
                continue

        if situacao == "EXONERADOS":
            if it["status"] not in ("EXONERADO", "ENCERRADO"):
                continue
        elif situacao == "ATIVOS":
            if it["status"] != "ATIVO":
                continue

        if local_filtro and (it["local_trabalho_nome"] or "").strip().upper() != local_filtro:
            continue
        if funcao_filtro and (it["funcao_nome"] or "").strip().upper() != funcao_filtro:
            continue
        if vinculo_filtro and (it["tipo_vinculo"] or "").strip().upper() != vinculo_filtro:
            continue
        if motivo_filtro and (it["motivo_desligamento"] or "").strip().upper() != motivo_filtro:
            continue

        if dt_ini_de:
            if not it["dt_inicio"] or it["dt_inicio"] < dt_ini_de:
                continue
        if dt_fim_ate:
            if not it["dt_termino"] or it["dt_termino"] > dt_fim_ate:
                continue

        if busca:
            match_nome = busca in (it["nome"] or "").upper()
            match_cpf = bool(busca_digits) and busca_digits in (it["cpf_limpo"] or "")
            match_portaria = busca in (it["numero_portaria"] or "").upper()
            if not (match_nome or match_cpf or match_portaria):
                continue

        filtrados.append(it)

    # Ordena: exercício mais recente, depois nome A-Z
    filtrados.sort(key=lambda x: (-x["ano_exercicio"], (x["nome"] or "").upper()))

    # KPIs e Rankings do conjunto filtrado
    cpfs_filtrados = {x["cpf_limpo"] for x in filtrados if x["cpf_limpo"]}
    qtd_exonerados = sum(1 for x in filtrados if x["status"] in ("EXONERADO", "ENCERRADO"))
    qtd_ativos = sum(1 for x in filtrados if x["status"] == "ATIVO")
    qtd_impedimentos = sum(1 for x in filtrados if x["impedimento_ativo"])
    folha_filtrada = sum(x["remuneracao_valor"] for x in filtrados)
    total_dias_filtrados = sum(x["dias_trabalhados"] for x in filtrados)

    cont_locais: Dict[str, int] = defaultdict(int)
    cont_funcoes: Dict[str, int] = defaultdict(int)
    cont_motivos: Dict[str, int] = defaultdict(int)
    for x in filtrados:
        if x["local_trabalho_nome"]:
            cont_locais[x["local_trabalho_nome"]] += 1
        if x["funcao_nome"]:
            cont_funcoes[x["funcao_nome"]] += 1
        if x["status"] in ("EXONERADO", "ENCERRADO"):
            cont_motivos[x["motivo_desligamento"]] += 1

    top_locais = sorted(cont_locais.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
    top_funcoes = sorted(cont_funcoes.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
    distribuicao_motivos = sorted(cont_motivos.items(), key=lambda kv: (-kv[1], kv[0]))

    return {
        "registros": filtrados,
        "kpis": {
            "total_registros": len(filtrados),
            "cpfs_unicos": len(cpfs_filtrados),
            "qtd_exonerados": qtd_exonerados,
            "qtd_ativos": qtd_ativos,
            "qtd_impedimentos": qtd_impedimentos,
            "folha_total": round(folha_filtrada, 2),
            "folha_total_brl": formatar_brl(folha_filtrada),
            "total_dias": total_dias_filtrados,
        },
        "comparativo_anos": comparativo_anos,
        "top_locais": top_locais,
        "top_funcoes": top_funcoes,
        "distribuicao_motivos": distribuicao_motivos,
        "opcoes_filtros": {
            "anos": anos_disponiveis,
            "locais": sorted(locais_set),
            "funcoes": sorted(funcoes_set),
            "vinculos": sorted(vinculos_set),
            "motivos": MOTIVOS_DESLIGAMENTO,
        },
    }


def montar_dossie_servidor(
    db,
    models: Dict[str, Any],
    user,
    func_id: int,
) -> Optional[Dict[str, Any]]:
    """
    Monta o Prontuário Histórico Completo de um servidor (multi-exercício por CPF),
    garantindo isolamento multi-secretarias.
    """
    Funcionario = models["Funcionario"]
    HistoricoVinculoExercicio = models["HistoricoVinculoExercicio"]
    HistoricoLotacao = models["HistoricoLotacao"]
    RescisaoHistorico = models["RescisaoHistorico"]
    ContratoGerado = models["ContratoGerado"]
    AssinaturaContrato = models["AssinaturaContrato"]
    DocumentoServidor = models["DocumentoServidor"]
    RegistroPonto = models["RegistroPonto"]
    JustificativaFalta = models["JustificativaFalta"]
    CertidaoTempoServico = models["CertidaoTempoServico"]
    Secretaria = models["Secretaria"]

    f_principal = db.session.get(Funcionario, func_id)
    if not f_principal:
        return None
    if not security.can_access_record(user, f_principal):
        return None

    hoje = date.today()
    sec_map = {s.id: s.nome for s in Secretaria.query.all()}

    # Localiza todos os registros Funcionario com o mesmo CPF dentro do escopo permitido
    cpf_limpo = normalizar_cpf_limpo(f_principal.cpf)
    if cpf_limpo:
        irm_q = security.scope_query(
            Funcionario.query.filter(Funcionario.cpf_limpo == cpf_limpo),
            Funcionario,
            user,
        )
        funcionarios_cpf = irm_q.all()
        if f_principal.id not in [x.id for x in funcionarios_cpf]:
            funcionarios_cpf.append(f_principal)
    else:
        funcionarios_cpf = [f_principal]

    func_ids = [x.id for x in funcionarios_cpf]
    funcs_by_id = {x.id: x for x in funcionarios_cpf}

    # 1. Linha do Tempo por Exercício
    hist_rows = (
        HistoricoVinculoExercicio.query.filter(
            HistoricoVinculoExercicio.funcionario_id.in_(func_ids)
        )
        .order_by(
            HistoricoVinculoExercicio.ano_exercicio.desc(),
            HistoricoVinculoExercicio.dt_inicio.desc(),
            HistoricoVinculoExercicio.id.desc(),
        )
        .all()
    )

    exercicios: List[Dict[str, Any]] = []
    chaves_ativas = set()
    for h in hist_rows:
        f_ref = funcs_by_id.get(h.funcionario_id, f_principal)
        item = _construir_item_historico(
            h=h,
            funcionario=f_ref,
            secretaria_nome=sec_map.get(h.secretaria_id, "Não Definida"),
            qtd_exercicios_cpf=len(hist_rows),
            hoje=hoje,
        )
        exercicios.append(item)
        if item["status"] == "ATIVO":
            chaves_ativas.add((h.funcionario_id, item["ano_exercicio"]))

    # Se o servidor está ativo hoje e o exercício atual não está listado como ATIVO no histórico, inclui
    for f_ref in funcionarios_cpf:
        if f_ref.ativo is True or f_ref.ativo is None:
            ano_f = int(getattr(f_ref, "ano_exercicio_atual", None) or (f_ref.dt_inicio.year if f_ref.dt_inicio else hoje.year))
            if (f_ref.id, ano_f) not in chaves_ativas:
                exercicios.insert(
                    0,
                    _construir_item_ativo_virtual(
                        f=f_ref,
                        secretaria_nome=sec_map.get(f_ref.secretaria_id, "Não Definida"),
                        qtd_exercicios_cpf=len(exercicios) + 1,
                        hoje=hoje,
                    ),
                )

    exercicios.sort(key=lambda x: (-x["ano_exercicio"], -(x["dt_inicio"].toordinal() if x["dt_inicio"] else 0)))

    # Tempo total consolidado (sem dupla contagem)
    intervalos_totais = [
        (
            ex["dt_inicio"],
            ex["dt_termino"] if ex["dt_termino"] else (hoje if ex["status"] == "ATIVO" else None),
        )
        for ex in exercicios
    ]
    tempo_total = calcular_tempo_consolidado(intervalos_totais, usar_hoje_se_aberto=False)

    # Alertas / Quarentena de RH
    alertas_rh = []
    impedimento_vigente = None
    for ex in exercicios:
        if ex["impedimento_recontratacao_ate"] or ex["observacao_restrita_rh"]:
            alerta = {
                "hist_id": ex["hist_id"],
                "ano_exercicio": ex["ano_exercicio"],
                "impedimento_ate": ex["impedimento_recontratacao_ate"],
                "impedimento_ate_br": ex["impedimento_ate_br"],
                "impedimento_ativo": ex["impedimento_ativo"],
                "motivo_impedimento": ex["motivo_impedimento"],
                "observacao_restrita_rh": ex["observacao_restrita_rh"],
            }
            alertas_rh.append(alerta)
            if ex["impedimento_ativo"]:
                if not impedimento_vigente or (
                    ex["impedimento_recontratacao_ate"] > impedimento_vigente["impedimento_ate"]
                ):
                    impedimento_vigente = alerta

    # 2. Histórico de Movimentações (Escolas/Locais/Funções)
    movimentacoes = (
        HistoricoLotacao.query.filter(HistoricoLotacao.funcionario_id.in_(func_ids))
        .order_by(HistoricoLotacao.data_mudanca.desc())
        .all()
    )

    # 3. Termos de Rescisão
    rescisoes_q = RescisaoHistorico.query.filter(
        (RescisaoHistorico.funcionario_id.in_(func_ids))
        | (RescisaoHistorico.cpf == f_principal.cpf)
    )
    rescisoes_q = security.scope_query(rescisoes_q, RescisaoHistorico, user)
    rescisoes = rescisoes_q.order_by(RescisaoHistorico.data_saida.desc(), RescisaoHistorico.id.desc()).all()

    # 4. Contratos Gerados (+ Gestoor Sign)
    contratos_q = ContratoGerado.query.filter(
        (ContratoGerado.funcionario_id.in_(func_ids))
        | (ContratoGerado.contratado_cpf == f_principal.cpf)
    )
    contratos_q = security.scope_query(contratos_q, ContratoGerado, user)
    contratos_rows = contratos_q.order_by(ContratoGerado.ano_exercicio.desc(), ContratoGerado.id.desc()).all()

    contratos = []
    for c in contratos_rows:
        ass = (
            AssinaturaContrato.query.filter_by(contrato_id=c.id)
            .order_by(AssinaturaContrato.id.desc())
            .first()
        )
        contratos.append(
            {
                "obj": c,
                "assinatura": ass,
                "tem_pdf_assinado": bool(ass and ass.status == "ASSINADO_ELETRONICAMENTE"),
            }
        )

    # 5. Documentos GED
    documentos_ged = (
        DocumentoServidor.query.filter(DocumentoServidor.funcionario_id.in_(func_ids))
        .order_by(DocumentoServidor.data_upload.desc())
        .all()
    )

    # 6. Frequência (Ponto agrupado por Ano/Mês) & Atestados
    pontos = (
        RegistroPonto.query.filter(RegistroPonto.funcionario_id.in_(func_ids))
        .order_by(RegistroPonto.data_hora.desc())
        .all()
    )
    freq_por_ano_mes: Dict[Tuple[int, int], Dict[str, Any]] = {}
    for p in pontos:
        chave = (p.data_hora.year, p.data_hora.month)
        if chave not in freq_por_ano_mes:
            freq_por_ano_mes[chave] = {
                "ano": p.data_hora.year,
                "mes": p.data_hora.month,
                "mes_label": f"{p.data_hora.month:02d}/{p.data_hora.year}",
                "total_batidas": 0,
                "dias_distintos": set(),
            }
        freq_por_ano_mes[chave]["total_batidas"] += 1
        freq_por_ano_mes[chave]["dias_distintos"].add(p.data_hora.date())

    frequencia_mensal = []
    for k in sorted(freq_por_ano_mes.keys(), reverse=True):
        row = freq_por_ano_mes[k]
        frequencia_mensal.append(
            {
                "ano": row["ano"],
                "mes": row["mes"],
                "mes_label": row["mes_label"],
                "total_batidas": row["total_batidas"],
                "dias_presentes": len(row["dias_distintos"]),
            }
        )

    atestados = (
        JustificativaFalta.query.filter(JustificativaFalta.funcionario_id.in_(func_ids))
        .order_by(JustificativaFalta.data_inicio_afastamento.desc(), JustificativaFalta.id.desc())
        .all()
    )

    # 7. Certidões de Tempo de Serviço já emitidas
    certidoes = (
        CertidaoTempoServico.query.filter(
            (CertidaoTempoServico.funcionario_id.in_(func_ids))
            | (CertidaoTempoServico.cpf == f_principal.cpf)
        )
        .order_by(CertidaoTempoServico.emitido_em.desc())
        .all()
    )

    anos_servidor = sorted({ex["ano_exercicio"] for ex in exercicios}, reverse=True)

    return {
        "funcionario": f_principal,
        "secretaria_nome": sec_map.get(f_principal.secretaria_id, "Não Definida"),
        "exercicios": exercicios,
        "anos_servidor": anos_servidor,
        "tempo_total": tempo_total,
        "movimentacoes": movimentacoes,
        "rescisoes": rescisoes,
        "contratos": contratos,
        "documentos_ged": documentos_ged,
        "frequencia_mensal": frequencia_mensal,
        "total_batidas_geral": len(pontos),
        "atestados": atestados,
        "certidoes": certidoes,
        "alertas_rh": alertas_rh,
        "impedimento_vigente": impedimento_vigente,
    }


def emitir_certidao_tempo_servico(
    db,
    models: Dict[str, Any],
    user,
    func_id: int,
    ano_filtro: Optional[int] = None,
    finalidade: Optional[str] = None,
    observacao: Optional[str] = None,
) -> Tuple[Optional[Any], Optional[str]]:
    """
    Emite e persiste uma Certidão de Tempo de Serviço (CTS) imutável com:
    - Numeração sequencial por ano (ex.: 0001/2026)
    - Código único de validação pública (CTS-2026-XXXXXXXX)
    - Hash SHA-256 dos períodos certificados
    """
    CertidaoTempoServico = models["CertidaoTempoServico"]

    dossie = montar_dossie_servidor(db, models, user, func_id)
    if not dossie:
        return None, "Servidor não encontrado ou acesso negado."

    f_obj = dossie["funcionario"]
    exercicios = dossie["exercicios"]
    if ano_filtro:
        exercicios = [ex for ex in exercicios if ex["ano_exercicio"] == int(ano_filtro)]

    if not exercicios:
        return None, "Não há períodos registrados para o exercício selecionado."

    hoje = date.today()
    periodos_snapshot = []
    intervalos = []
    for ex in sorted(exercicios, key=lambda x: (x["ano_exercicio"], x["dt_inicio"] or date.min)):
        dt_fim_efet = ex["dt_termino"] if ex["dt_termino"] else (hoje if ex["status"] == "ATIVO" else None)
        dias = calcular_dias_periodo(ex["dt_inicio"], dt_fim_efet, usar_hoje_se_aberto=False)
        intervalos.append((ex["dt_inicio"], dt_fim_efet))
        periodos_snapshot.append(
            {
                "ano_exercicio": ex["ano_exercicio"],
                "secretaria": ex["secretaria_nome"],
                "local_trabalho": ex["local_trabalho_nome"],
                "funcao": ex["funcao_nome"],
                "tipo_vinculo": ex["tipo_vinculo"],
                "jornada_trabalho": ex["jornada_trabalho"],
                "numero_portaria": ex["numero_portaria"],
                "dt_inicio_br": ex["dt_inicio_br"],
                "dt_termino_br": ex["dt_termino_br"],
                "dias": dias,
                "tempo_extenso": formatar_tempo_extenso(dias),
                "status": ex["status"],
                "motivo_desligamento": ex["motivo_desligamento"],
            }
        )

    consolidado = calcular_tempo_consolidado(intervalos, usar_hoje_se_aberto=False)
    ano_atual = hoje.year

    # Numeração sequencial segura por ano
    qtd_ano = CertidaoTempoServico.query.filter(
        CertidaoTempoServico.numero_certidao.like(f"%/{ano_atual}")
    ).count()
    numero_cert = f"{qtd_ano + 1:04d}/{ano_atual}"

    codigo_val = f"CTS-{ano_atual}-{secrets.token_hex(4).upper()}"
    while CertidaoTempoServico.query.filter_by(codigo_validacao=codigo_val).first():
        codigo_val = f"CTS-{ano_atual}-{secrets.token_hex(4).upper()}"

    finalidade_limpa = (finalidade or "").strip() or FINALIDADES_CERTIDAO[0]
    payload_canonico = json.dumps(
        {
            "numero": numero_cert,
            "codigo": codigo_val,
            "nome": f_obj.nome,
            "cpf": f_obj.cpf,
            "total_dias": consolidado["total_dias"],
            "periodos": periodos_snapshot,
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    hash_sha = hashlib.sha256(payload_canonico.encode("utf-8")).hexdigest()

    cert = CertidaoTempoServico(
        codigo_validacao=codigo_val,
        numero_certidao=numero_cert,
        funcionario_id=f_obj.id,
        secretaria_id=f_obj.secretaria_id,
        nome_servidor=f_obj.nome,
        cpf=f_obj.cpf,
        rg=f_obj.rg,
        ano_filtro=int(ano_filtro) if ano_filtro else None,
        total_dias=consolidado["total_dias"],
        tempo_extenso=consolidado["tempo_extenso"],
        periodos_json=json.dumps(periodos_snapshot, ensure_ascii=False),
        finalidade=finalidade_limpa,
        observacao=(observacao or "").strip() or None,
        hash_sha256=hash_sha,
        emitido_por_id=user.id,
    )
    db.session.add(cert)
    db.session.commit()

    return cert, None


def recontratar_servidor_novo_exercicio(
    db,
    models: Dict[str, Any],
    user,
    func_id: int,
    dados: Dict[str, Any],
) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """
    Reativa / recontrata um servidor exonerado para um novo exercício:
    1. Checa isolamento multi-secretarias.
    2. Valida alerta de quarentena / impedimento legal (exige confirmação explícita).
    3. Garante que o exercício anterior esteja arquivado/congelado em HistoricoVinculoExercicio.
    4. Atualiza Funcionario com os novos dados (ativo=True), registra HistoricoLotacao
       se houve troca de unidade/função e cria registro ATIVO do novo exercício.
    """
    Funcionario = models["Funcionario"]
    HistoricoVinculoExercicio = models["HistoricoVinculoExercicio"]
    HistoricoLotacao = models["HistoricoLotacao"]
    LocalTrabalho = models["LocalTrabalho"]
    Funcao = models["Funcao"]

    f = db.session.get(Funcionario, func_id)
    if not f:
        return False, "Servidor não encontrado.", None
    if not security.can_access_record(user, f):
        return False, "Acesso negado: servidor pertence a outra secretaria.", None

    hoje = date.today()

    # 1. Verifica impedimento/quarentena vigente
    imp_reg = (
        HistoricoVinculoExercicio.query.filter(
            HistoricoVinculoExercicio.funcionario_id == f.id,
            HistoricoVinculoExercicio.impedimento_recontratacao_ate >= hoje,
        )
        .order_by(HistoricoVinculoExercicio.impedimento_recontratacao_ate.desc())
        .first()
    )
    confirmar_imp = str(dados.get("confirmar_impedimento") or "").lower() in ("1", "true", "on", "sim")
    justificativa_imp = (dados.get("justificativa_impedimento") or "").strip()

    if imp_reg and not confirmar_imp:
        return (
            False,
            f"ATENÇÃO: Existe alerta de quarentena/impedimento de recontratação vigente até {formatar_data_br(imp_reg.impedimento_recontratacao_ate)}. Marque a confirmação de ciência e informe a justificativa para prosseguir.",
            {
                "bloqueio_impedimento": True,
                "impedimento_ate": formatar_data_br(imp_reg.impedimento_recontratacao_ate),
                "motivo": imp_reg.motivo_impedimento or imp_reg.observacao_restrita_rh or "",
            },
        )
    if imp_reg and confirmar_imp and not justificativa_imp:
        return (
            False,
            "Informe a justificativa administrativa para autorizar a recontratação durante o prazo de impedimento.",
            {"bloqueio_impedimento": True},
        )

    dt_inicio = parse_date_iso(dados.get("dt_inicio"))
    dt_termino = parse_date_iso(dados.get("dt_termino"))
    if not dt_inicio:
        return False, "Informe a data de início do novo exercício.", None
    if dt_termino and dt_termino < dt_inicio:
        return False, "A data de término não pode ser anterior à data de início.", None

    ano_destino = int(dados.get("ano_exercicio") or dt_inicio.year)

    # 2. Garante que o exercício anterior esteja preservado no histórico (caso não estivesse)
    ja_hist_ant = HistoricoVinculoExercicio.query.filter(
        HistoricoVinculoExercicio.funcionario_id == f.id,
        HistoricoVinculoExercicio.status.in_(["EXONERADO", "ENCERRADO"]),
    ).first()
    if not ja_hist_ant and (f.ativo is False):
        registrar_snapshot_rescisao(
            db=db,
            models=models,
            funcionario=f,
            dt_inicio=f.dt_inicio,
            dt_saida=f.dt_termino or hoje,
            user_id=user.id,
        )

    # 3. Captura lotação/função anterior para log de movimentação
    antiga_sec = f.secretaria.nome if f.secretaria else "N/A"
    antigo_local = f.local_trabalho.nome if f.local_trabalho else (f.lotacao or "N/A")
    antiga_funcao = f.funcao.nome if f.funcao else "N/A"

    novo_local_id = int(dados["local_trabalho_id"]) if str(dados.get("local_trabalho_id") or "").isdigit() else f.local_trabalho_id
    nova_funcao_id = int(dados["funcao_id"]) if str(dados.get("funcao_id") or "").isdigit() else f.funcao_id
    novo_vinculo = (dados.get("tipo_vinculo") or "").strip() or f.tipo_vinculo or "Contratado"
    nova_jornada = (dados.get("jornada_trabalho") or "").strip() or f.jornada_trabalho
    nova_rem_str = (dados.get("remuneracao") or "").strip()
    nova_portaria = (dados.get("numero_portaria") or "").strip() or None
    novo_num_vinculo = (dados.get("num_vinculo") or "").strip() or f.num_vinculo

    # Valida escopo do novo local, se informado
    novo_local_obj = db.session.get(LocalTrabalho, novo_local_id) if novo_local_id else None
    if novo_local_obj and not security.can_access_record(user, novo_local_obj):
        return False, "Acesso negado: o local de trabalho escolhido pertence a outra secretaria.", None
    nova_funcao_obj = db.session.get(Funcao, nova_funcao_id) if nova_funcao_id else None

    # 4. Reativa o cadastro do servidor (reaproveitando dados pessoais, bancários, GED e biometria!)
    f.ativo = True
    f.ano_exercicio_atual = ano_destino
    f.dt_inicio = dt_inicio
    f.dt_termino = dt_termino
    if novo_local_obj:
        f.local_trabalho_id = novo_local_obj.id
        f.lotacao = novo_local_obj.nome
    if nova_funcao_obj:
        f.funcao_id = nova_funcao_obj.id
    f.tipo_vinculo = novo_vinculo
    if nova_jornada:
        f.jornada_trabalho = nova_jornada
    if nova_rem_str:
        f.remuneracao = nova_rem_str
        try:
            f.remuneracao_valor = float(security.parse_remuneracao_float(nova_rem_str))
        except Exception:
            pass
    if nova_portaria:
        f.numero_portaria = nova_portaria
    if novo_num_vinculo:
        f.num_vinculo = novo_num_vinculo

    # 5. Registra movimentação se houve mudança de escola ou função (ou retorno de exercício)
    novo_local_nome = novo_local_obj.nome if novo_local_obj else antigo_local
    nova_funcao_nome = nova_funcao_obj.nome if nova_funcao_obj else antiga_funcao
    mov = HistoricoLotacao(
        funcionario_id=f.id,
        antiga_secretaria=antiga_sec,
        antigo_local=f"{antigo_local} (Retorno Exercício {ano_destino})",
        antiga_funcao=f"{antiga_funcao} → {nova_funcao_nome}",
        quem_mudou_id=user.id,
    )
    db.session.add(mov)

    # 6. Cria registro ATIVO no HistoricoVinculoExercicio para o novo exercício
    sal_val = float(getattr(f, "remuneracao_valor", 0.0) or 0.0)
    obs_novo = f"Recontratação/Reativação para o exercício {ano_destino}"
    if imp_reg and justificativa_imp:
        obs_novo += f" | Autorizado com alerta de impedimento: {justificativa_imp}"

    novo_hist = HistoricoVinculoExercicio(
        funcionario_id=f.id,
        secretaria_id=f.secretaria_id,
        ano_exercicio=ano_destino,
        funcao_nome=nova_funcao_nome,
        local_trabalho_nome=novo_local_nome,
        tipo_vinculo=novo_vinculo,
        jornada_trabalho=f.jornada_trabalho,
        remuneracao=f.remuneracao or (formatar_brl(sal_val) if sal_val > 0 else "---"),
        remuneracao_valor=sal_val,
        gratificacao_valor=float(getattr(f, "gratificacao_valor", 0.0) or 0.0),
        dt_inicio=dt_inicio,
        dt_termino=dt_termino,
        numero_portaria=f.numero_portaria or f.num_vinculo,
        status="ATIVO",
        observacao=obs_novo,
        criado_por_id=user.id,
    )
    db.session.add(novo_hist)
    db.session.commit()

    return (
        True,
        f"Servidor {f.nome} recontratado/reativado com sucesso para o exercício {ano_destino}! Histórico anterior preservado integralmente.",
        {
            "funcionario_id": f.id,
            "ano_exercicio": ano_destino,
            "com_quebra_impedimento": bool(imp_reg),
            "justificativa_impedimento": justificativa_imp,
        },
    )
