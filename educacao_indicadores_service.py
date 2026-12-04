"""
Serviço de Lotação Pedagógica de Professores (1º ao 9º Ano + Multi-Escola)
e Inteligência de Indicadores Educacionais — Gestoor 360
==========================================================================
Centraliza:
- Regras de detecção de Secretaria de Educação e funções de Professor.
- Normalização e resumo de anos escolares (1º ao 9º Ano).
- Persistência transacional de lotações pedagógicas (Professor × Escola × Ano).
- Motor analítico de Indicadores Educacionais (KPIs, Mapa de Calor Escola × Ano,
  Ranking de Escolas, Desempenho por Ano, Evolução por Ciclo, Visão por Professor
  e Exportação Excel).
"""

from __future__ import annotations

import io
import json
import unicodedata
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

import xlsxwriter

ANOS_ESCOLARES: List[int] = [1, 2, 3, 4, 5, 6, 7, 8, 9]

DISCIPLINAS_PADRAO: List[str] = [
    "POLIVALENTE / GERAL",
    "LÍNGUA PORTUGUESA",
    "MATEMÁTICA",
    "CIÊNCIAS",
    "HISTÓRIA",
    "GEOGRAFIA",
    "LÍNGUA INGLESA",
    "EDUCAÇÃO FÍSICA",
    "ARTES",
    "ENSINO RELIGIOSO",
    "REFORÇO / ALFABETIZAÇÃO",
    "OUTRA",
]

TURNOS_PADRAO: List[str] = ["MANHÃ", "TARDE", "NOITE", "INTEGRAL"]

TIPOS_AVALIACAO: List[Tuple[str, str]] = [
    ("DIAGNOSTICA", "Avaliação Diagnóstica"),
    ("BIMESTRAL", "Avaliação Bimestral"),
    ("SAEB_SAEPI", "Simulado SAEB / SAEPI"),
    ("FLUENCIA_LEITORA", "Fluência Leitora / Alfabetização"),
    ("IDEB", "Índice / Projeção IDEB"),
    ("SIMULADO", "Simulado Municipal"),
]

COMPONENTES_AVALIACAO: List[Tuple[str, str]] = [
    ("GERAL", "Índice Geral (Todas as Áreas)"),
    ("PORTUGUES", "Língua Portuguesa"),
    ("MATEMATICA", "Matemática"),
    ("ALFABETIZACAO", "Alfabetização / Fluência Leitora"),
    ("CIENCIAS", "Ciências"),
]

COMPONENTES_LABELS: Dict[str, str] = dict(COMPONENTES_AVALIACAO)
TIPOS_AVALIACAO_LABELS: Dict[str, str] = dict(TIPOS_AVALIACAO)


def _norm_ascii(texto: Optional[str]) -> str:
    if not texto:
        return ""
    s = unicodedata.normalize("NFKD", str(texto))
    return "".join(ch for ch in s if not unicodedata.combining(ch)).upper().strip()


def eh_secretaria_educacao(secretaria_obj: Any) -> bool:
    """Identifica se uma Secretaria é de Educação (ex.: SEME, Secretaria Municipal de Educação)."""
    if not secretaria_obj:
        return False
    nome = _norm_ascii(getattr(secretaria_obj, "nome", "") or "")
    sigla = _norm_ascii(getattr(secretaria_obj, "sigla", "") or "")
    return ("EDUCA" in nome) or (sigla in ("SEME", "SME", "SEMED", "SEDUC"))


def eh_funcao_professor(nome_funcao: Optional[str]) -> bool:
    """Identifica qualquer cargo/função docente (Professor, Professora, Prof., Docente)."""
    n = _norm_ascii(nome_funcao)
    if not n:
        return False
    return ("PROFESSOR" in n) or ("DOCENTE" in n) or n.startswith("PROF.") or n.startswith("PROF ")


def parse_anos_ofertados(raw: Any) -> List[int]:
    """Converte string JSON, CSV ou lista em lista ordenada e única de inteiros (1..9)."""
    if not raw:
        return []
    itens: List[Any] = []
    if isinstance(raw, (list, tuple, set)):
        itens = list(raw)
    elif isinstance(raw, str):
        s = raw.strip()
        if not s:
            return []
        try:
            parsed = json.loads(s)
            if isinstance(parsed, list):
                itens = parsed
            else:
                itens = [parsed]
        except Exception:
            itens = [p.strip() for p in s.replace(";", ",").split(",") if p.strip()]
    else:
        itens = [raw]

    validos = set()
    for it in itens:
        try:
            num = int(str(it).replace("º", "").replace("°", "").strip())
            if 1 <= num <= 9:
                validos.add(num)
        except Exception:
            continue
    return sorted(validos)


def serializar_anos_ofertados(anos: Any) -> Optional[str]:
    """Serializa lista de anos (1..9) em JSON canônico ou None se vazio."""
    lista = parse_anos_ofertados(anos)
    return json.dumps(lista) if lista else None


def formatar_anos_resumo(anos: Iterable[int]) -> str:
    """Ex.: [1,2,3,4,5] -> '1º ao 5º Ano'; [1,3,5] -> '1º, 3º, 5º Ano'."""
    lista = parse_anos_ofertados(list(anos))
    if not lista:
        return ""
    if len(lista) == 1:
        return f"{lista[0]}º Ano"
    # Verifica se é sequência contínua
    if lista == list(range(lista[0], lista[-1] + 1)):
        return f"{lista[0]}º ao {lista[-1]}º Ano"
    return ", ".join(f"{a}º" for a in lista) + " Ano"


def formatar_valor_escala(valor: Optional[float], escala_tipo: str = "NOTA_0_10") -> str:
    if valor is None:
        return "—"
    try:
        v = float(valor)
    except Exception:
        return "—"
    if escala_tipo == "PERCENTUAL_0_100":
        return f"{v:.1f}%".replace(".", ",")
    return f"{v:.2f}".replace(".", ",")


def classificar_faixa(valor: Optional[float], meta: float, faixa_atencao: float) -> str:
    """Classifica nota/índice em META (verde), ATENCAO (amarelo) ou CRITICO (vermelho)."""
    if valor is None:
        return "SEM_NOTA"
    if valor >= meta:
        return "META"
    if valor >= faixa_atencao:
        return "ATENCAO"
    return "CRITICO"


def sincronizar_lotacoes_professor(
    db,
    ProfessorLotacaoPedagogica,
    LocalTrabalho,
    funcionario,
    lotacoes_estruturadas: List[Dict[str, Any]],
    ano_letivo: Optional[int] = None,
) -> int:
    """
    Substitui de forma limpa e transacional as lotações pedagógicas ativas do professor
    para o ano letivo informado, garantindo que todas as escolas pertençam à secretaria
    do servidor. Retorna o total de registros (escola × ano) salvos.
    """
    ano_ref = int(ano_letivo or getattr(funcionario, "ano_exercicio_atual", None) or datetime.now().year)

    # Remove lotações anteriores do mesmo ano letivo para este professor
    ProfessorLotacaoPedagogica.query.filter_by(
        funcionario_id=funcionario.id,
        ano_letivo=ano_ref,
    ).delete(synchronize_session=False)

    if not lotacoes_estruturadas:
        return 0

    chaves_vistas = set()
    total_salvos = 0
    for item in lotacoes_estruturadas:
        try:
            local_id = int(item.get("local_trabalho_id") or 0)
        except Exception:
            continue
        if not local_id:
            continue
        loc_obj = db.session.get(LocalTrabalho, local_id)
        if not loc_obj:
            continue
        if loc_obj.secretaria_id and int(loc_obj.secretaria_id) != int(funcionario.secretaria_id):
            continue

        anos = parse_anos_ofertados(item.get("anos"))
        if not anos:
            continue

        disciplina = (str(item.get("disciplina") or "POLIVALENTE / GERAL").strip().upper())[:60] or "POLIVALENTE / GERAL"
        turno = (str(item.get("turno") or "").strip().upper())[:20] or None
        is_principal = bool(item.get("principal")) or (
            funcionario.local_trabalho_id is not None and int(funcionario.local_trabalho_id) == local_id
        )

        for ano in anos:
            chave = (local_id, ano, disciplina)
            if chave in chaves_vistas:
                continue
            chaves_vistas.add(chave)
            reg = ProfessorLotacaoPedagogica(
                municipio_id=funcionario.municipio_id,
                secretaria_id=funcionario.secretaria_id,
                funcionario_id=funcionario.id,
                local_trabalho_id=local_id,
                ano_escolar=ano,
                disciplina=disciplina,
                turno=turno,
                principal=is_principal,
                ano_letivo=ano_ref,
                ativo=True,
            )
            db.session.add(reg)
            total_salvos += 1

    return total_salvos


def agrupar_lotacoes_professor(registros: List[Any]) -> Dict[str, Any]:
    """
    Agrupa linhas de ProfessorLotacaoPedagogica de um professor por escola,
    retornando estrutura pronta para o formulário de edição e exibição na ficha/tabela.
    """
    por_escola: Dict[int, Dict[str, Any]] = {}
    for r in registros:
        lid = r.local_trabalho_id
        if lid not in por_escola:
            por_escola[lid] = {
                "local_trabalho_id": lid,
                "escola_nome": r.local_trabalho.nome if getattr(r, "local_trabalho", None) else f"Unidade #{lid}",
                "principal": bool(r.principal),
                "disciplina": r.disciplina or "POLIVALENTE / GERAL",
                "turno": r.turno or "",
                "anos": [],
            }
        if r.principal:
            por_escola[lid]["principal"] = True
        if r.ano_escolar not in por_escola[lid]["anos"]:
            por_escola[lid]["anos"].append(int(r.ano_escolar))

    escolas_list = sorted(
        por_escola.values(),
        key=lambda x: (0 if x["principal"] else 1, x["escola_nome"]),
    )
    todos_anos = set()
    resumos_partes = []
    for esc in escolas_list:
        esc["anos"] = sorted(esc["anos"])
        esc["anos_resumo"] = formatar_anos_resumo(esc["anos"])
        todos_anos.update(esc["anos"])
        resumos_partes.append(f"{esc['escola_nome']}: {esc['anos_resumo']}")

    return {
        "escolas": escolas_list,
        "anos_todos": sorted(todos_anos),
        "anos_resumo": formatar_anos_resumo(todos_anos),
        "qtd_escolas": len(escolas_list),
        "resumo_completo": " • ".join(resumos_partes),
    }


def obter_mapa_lotacoes_professores(
    ProfessorLotacaoPedagogica,
    funcionario_ids: List[int],
    ano_letivo: Optional[int] = None,
) -> Dict[int, Dict[str, Any]]:
    """Carrega em uma única consulta as lotações pedagógicas de uma lista de servidores."""
    if not funcionario_ids:
        return {}
    q = ProfessorLotacaoPedagogica.query.filter(
        ProfessorLotacaoPedagogica.funcionario_id.in_(funcionario_ids),
        ProfessorLotacaoPedagogica.ativo.is_(True),
    )
    if ano_letivo:
        q = q.filter(ProfessorLotacaoPedagogica.ano_letivo == int(ano_letivo))
    rows = q.order_by(ProfessorLotacaoPedagogica.principal.desc(), ProfessorLotacaoPedagogica.ano_escolar.asc()).all()

    por_func: Dict[int, List[Any]] = defaultdict(list)
    for r in rows:
        por_func[r.funcionario_id].append(r)

    return {fid: agrupar_lotacoes_professor(lst) for fid, lst in por_func.items()}


def construir_dashboard_indicadores(
    *,
    escolas: List[Any],
    ciclos: List[Any],
    ciclo_atual: Any,
    indicadores_ciclo: List[Any],
    indicadores_todos_ciclos: List[Any],
    lotacoes_pedagogicas: List[Any],
    componente_filtro: str = "GERAL",
) -> Dict[str, Any]:
    """
    Constrói o pacote analítico completo do Módulo de Indicadores Educacionais:
    - KPIs executivos (média da rede, maior/menor índice, ano com mais dificuldade, cobertura docente)
    - Matriz de calor (Escolas × 1º ao 9º Ano) com professores lotados em cada célula
    - Ranking de Escolas (melhor → prioridade de intervenção)
    - Desempenho por Ano Escolar (1º ao 9º Ano)
    - Evolução histórica por ciclo
    - Visão por Professor (escolas, anos, média das turmas e evolução entre ciclos)
    """
    escala = getattr(ciclo_atual, "escala_tipo", None) or "NOTA_0_10"
    meta_rede = float(getattr(ciclo_atual, "meta_rede", None) or (70.0 if escala == "PERCENTUAL_0_100" else 6.0))
    faixa_atencao = float(getattr(ciclo_atual, "faixa_atencao", None) or (50.0 if escala == "PERCENTUAL_0_100" else 4.5))
    comp_norm = (componente_filtro or "GERAL").strip().upper()

    # Mapa de professores por (escola_id, ano_escolar) e escolas por professor
    profs_por_celula: Dict[Tuple[int, int], List[Dict[str, Any]]] = defaultdict(list)
    escolas_por_prof: Dict[int, set] = defaultdict(set)
    profs_info: Dict[int, Dict[str, Any]] = {}

    for lot in lotacoes_pedagogicas:
        f = getattr(lot, "funcionario", None)
        if not f or (f.ativo is False):
            continue
        escolas_por_prof[f.id].add(lot.local_trabalho_id)
        if f.id not in profs_info:
            profs_info[f.id] = {
                "id": f.id,
                "nome": f.nome,
                "funcao": f.funcao.nome if getattr(f, "funcao", None) else "PROFESSOR",
                "telefone": f.telefone or "",
                "lotacoes": [],
            }
        profs_info[f.id]["lotacoes"].append(
            {
                "escola_id": lot.local_trabalho_id,
                "escola_nome": lot.local_trabalho.nome if getattr(lot, "local_trabalho", None) else f"Escola #{lot.local_trabalho_id}",
                "ano_escolar": int(lot.ano_escolar),
                "disciplina": lot.disciplina or "POLIVALENTE / GERAL",
                "turno": lot.turno or "",
                "principal": bool(lot.principal),
            }
        )

    for lot in lotacoes_pedagogicas:
        f = getattr(lot, "funcionario", None)
        if not f or (f.ativo is False):
            continue
        chave = (int(lot.local_trabalho_id), int(lot.ano_escolar))
        # Evita duplicar o mesmo professor na mesma célula
        if not any(p["id"] == f.id and p["disciplina"] == (lot.disciplina or "POLIVALENTE / GERAL") for p in profs_por_celula[chave]):
            profs_por_celula[chave].append(
                {
                    "id": f.id,
                    "nome": f.nome,
                    "funcao": f.funcao.nome if getattr(f, "funcao", None) else "PROFESSOR",
                    "disciplina": lot.disciplina or "POLIVALENTE / GERAL",
                    "turno": lot.turno or "",
                    "principal": bool(lot.principal),
                    "multi_escola": len(escolas_por_prof[f.id]) > 1,
                    "qtd_escolas": len(escolas_por_prof[f.id]),
                }
            )

    # Mapa de indicadores do ciclo atual por (escola_id, ano_escolar)
    # Se comp_norm == 'GERAL', prioriza o lançamento explícito 'GERAL'; se não houver, faz a média dos componentes lançados naquela célula.
    ind_por_celula_comp: Dict[Tuple[int, int], Dict[str, Any]] = defaultdict(dict)
    for ind in indicadores_ciclo:
        chave = (int(ind.local_trabalho_id), int(ind.ano_escolar))
        ind_por_celula_comp[chave][(ind.componente or "GERAL").upper()] = ind

    # Identifica ciclo anterior (para cálculo de evolução / delta)
    ciclo_anterior = None
    if ciclo_atual and len(ciclos) > 1:
        ciclos_ord = sorted(ciclos, key=lambda c: (c.ano_letivo or 0, c.data_aplicacao or datetime.min.date(), c.id))
        ids_ord = [c.id for c in ciclos_ord]
        if ciclo_atual.id in ids_ord:
            idx = ids_ord.index(ciclo_atual.id)
            if idx > 0:
                ciclo_anterior = ciclos_ord[idx - 1]

    ind_anterior_por_celula: Dict[Tuple[int, int], float] = {}
    historico_por_celula: Dict[Tuple[int, int], List[Dict[str, Any]]] = defaultdict(list)
    medias_por_ciclo_acum: Dict[int, List[float]] = defaultdict(list)

    # Agrupa todos os indicadores por (ciclo_id, escola_id, ano_escolar)
    todos_agrupados: Dict[Tuple[int, int, int], Dict[str, Any]] = defaultdict(dict)
    for ind in indicadores_todos_ciclos:
        todos_agrupados[(int(ind.ciclo_id), int(ind.local_trabalho_id), int(ind.ano_escolar))][(ind.componente or "GERAL").upper()] = ind

    ciclos_by_id = {c.id: c for c in ciclos}
    ciclos_ord_all = sorted(ciclos, key=lambda c: (c.ano_letivo or 0, c.data_aplicacao or datetime.min.date(), c.id))

    def _valor_efetivo_comps(comp_map: Dict[str, Any], comp_target: str) -> Tuple[Optional[float], Optional[Any]]:
        if comp_target in comp_map and comp_map[comp_target].indice_valor is not None:
            return float(comp_map[comp_target].indice_valor), comp_map[comp_target]
        if comp_target == "GERAL" and comp_map:
            vals = [float(x.indice_valor) for x in comp_map.values() if x.indice_valor is not None]
            if vals:
                return round(sum(vals) / len(vals), 2), next(iter(comp_map.values()))
        return None, None

    for (cid, eid, ano), cmap in todos_agrupados.items():
        val, _ = _valor_efetivo_comps(cmap, comp_norm)
        if val is not None:
            medias_por_ciclo_acum[cid].append(val)
            if ciclo_anterior and cid == ciclo_anterior.id:
                ind_anterior_por_celula[(eid, ano)] = val
            c_obj = ciclos_by_id.get(cid)
            historico_por_celula[(eid, ano)].append(
                {
                    "ciclo_id": cid,
                    "ciclo_nome": c_obj.nome if c_obj else f"Ciclo #{cid}",
                    "valor": round(val, 2),
                    "valor_fmt": formatar_valor_escala(val, getattr(c_obj, "escala_tipo", escala)),
                }
            )

    # Monta a matriz de calor (Escolas × 1º ao 9º Ano)
    heatmap_linhas: List[Dict[str, Any]] = []
    ranking_escolas: List[Dict[str, Any]] = []
    valores_por_ano: Dict[int, List[float]] = defaultdict(list)
    todos_valores_rede: List[float] = []
    celulas_avaliadas: List[Dict[str, Any]] = []
    turmas_sem_professor: List[Dict[str, Any]] = []
    total_turmas_ofertadas = 0
    total_turmas_com_professor = 0

    for esc in sorted(escolas, key=lambda e: (e.nome or "").upper()):
        anos_ofertados = parse_anos_ofertados(getattr(esc, "anos_ofertados", None))
        # Se a escola ainda não configurou anos ofertados, deduz se houver lotações ou notas
        if not anos_ofertados:
            deduzidos = set()
            for (eid, ano) in profs_por_celula.keys():
                if eid == esc.id:
                    deduzidos.add(ano)
            for (eid, ano) in ind_por_celula_comp.keys():
                if eid == esc.id:
                    deduzidos.add(ano)
            anos_ofertados_efetivos = sorted(deduzidos)
        else:
            anos_ofertados_efetivos = anos_ofertados

        celulas = {}
        vals_escola = []
        alunos_av_escola = 0
        alunos_prev_escola = 0

        for ano in ANOS_ESCOLARES:
            chave = (esc.id, ano)
            ofertado = (ano in anos_ofertados) if anos_ofertados else (ano in anos_ofertados_efetivos)
            profs = profs_por_celula.get(chave, [])
            cmap = ind_por_celula_comp.get(chave, {})
            val, ind_ref = _valor_efetivo_comps(cmap, comp_norm)

            if ofertado:
                total_turmas_ofertadas += 1
                if profs:
                    total_turmas_com_professor += 1
                else:
                    turmas_sem_professor.append(
                        {
                            "escola_id": esc.id,
                            "escola_nome": esc.nome,
                            "ano_escolar": ano,
                            "ano_label": f"{ano}º Ano",
                        }
                    )

            status = "NAO_OFERTADO"
            if ofertado or val is not None or profs:
                status = classificar_faixa(val, meta_rede, faixa_atencao)

            val_ant = ind_anterior_por_celula.get(chave)
            delta = round(val - val_ant, 2) if (val is not None and val_ant is not None) else None

            componentes_detalhe = []
            for c_code, c_ind in sorted(cmap.items()):
                if c_ind.indice_valor is not None:
                    componentes_detalhe.append(
                        {
                            "componente": c_code,
                            "label": COMPONENTES_LABELS.get(c_code, c_code),
                            "valor": round(float(c_ind.indice_valor), 2),
                            "valor_fmt": formatar_valor_escala(c_ind.indice_valor, escala),
                            "pct_proficiente": c_ind.pct_proficiente,
                            "pct_abaixo_basico": c_ind.pct_abaixo_basico,
                            "alunos_avaliados": c_ind.alunos_avaliados,
                            "alunos_previstos": c_ind.alunos_previstos,
                            "observacao": c_ind.observacao_pedagogica or "",
                        }
                    )

            hist_list = sorted(
                historico_por_celula.get(chave, []),
                key=lambda h: next((i for i, c in enumerate(ciclos_ord_all) if c.id == h["ciclo_id"]), 999),
            )

            celula_dict = {
                "escola_id": esc.id,
                "escola_nome": esc.nome,
                "ano_escolar": ano,
                "ano_label": f"{ano}º Ano",
                "ofertado": ofertado,
                "valor": round(val, 2) if val is not None else None,
                "valor_fmt": formatar_valor_escala(val, escala),
                "delta": delta,
                "status": status,
                "pct_proficiente": ind_ref.pct_proficiente if ind_ref else None,
                "pct_abaixo_basico": ind_ref.pct_abaixo_basico if ind_ref else None,
                "alunos_avaliados": ind_ref.alunos_avaliados if ind_ref else None,
                "alunos_previstos": ind_ref.alunos_previstos if ind_ref else None,
                "observacao": (ind_ref.observacao_pedagogica or "") if ind_ref else "",
                "professores": profs,
                "componentes": componentes_detalhe,
                "historico": hist_list,
            }
            celulas[ano] = celula_dict

            if val is not None:
                vals_escola.append(val)
                valores_por_ano[ano].append(val)
                todos_valores_rede.append(val)
                celulas_avaliadas.append(celula_dict)
                if ind_ref:
                    alunos_av_escola += int(ind_ref.alunos_avaliados or 0)
                    alunos_prev_escola += int(ind_ref.alunos_previstos or 0)

        media_escola = round(sum(vals_escola) / len(vals_escola), 2) if vals_escola else None
        status_escola = classificar_faixa(media_escola, meta_rede, faixa_atencao)

        # Professores únicos vinculados à escola
        profs_escola_ids = set()
        for ano in ANOS_ESCOLARES:
            for p in celulas[ano]["professores"]:
                profs_escola_ids.add(p["id"])

        linha_escola = {
            "escola_id": esc.id,
            "escola_nome": esc.nome,
            "anos_ofertados": anos_ofertados,
            "anos_ofertados_resumo": formatar_anos_resumo(anos_ofertados) if anos_ofertados else "Não configurado",
            "media": media_escola,
            "media_fmt": formatar_valor_escala(media_escola, escala),
            "status": status_escola,
            "turmas_avaliadas": len(vals_escola),
            "qtd_professores": len(profs_escola_ids),
            "alunos_avaliados": alunos_av_escola,
            "alunos_previstos": alunos_prev_escola,
            "celulas": celulas,
        }
        heatmap_linhas.append(linha_escola)
        if media_escola is not None:
            ranking_escolas.append(linha_escola)

    ranking_escolas.sort(key=lambda x: x["media"], reverse=True)

    # Desempenho por Ano Escolar (1º ao 9º)
    desempenho_por_ano: List[Dict[str, Any]] = []
    for ano in ANOS_ESCOLARES:
        vals = valores_por_ano.get(ano, [])
        media_ano = round(sum(vals) / len(vals), 2) if vals else None
        desempenho_por_ano.append(
            {
                "ano": ano,
                "label": f"{ano}º Ano",
                "media": media_ano,
                "media_fmt": formatar_valor_escala(media_ano, escala),
                "qtd_escolas": len(vals),
                "status": classificar_faixa(media_ano, meta_rede, faixa_atencao),
            }
        )

    anos_com_nota = [a for a in desempenho_por_ano if a["media"] is not None]
    ano_mais_dificuldade = min(anos_com_nota, key=lambda x: x["media"]) if anos_com_nota else None
    ano_melhor_indice = max(anos_com_nota, key=lambda x: x["media"]) if anos_com_nota else None

    # Maior e menor índice individual (Escola + Ano)
    maior_celula = max(celulas_avaliadas, key=lambda c: c["valor"]) if celulas_avaliadas else None
    menor_celula = min(celulas_avaliadas, key=lambda c: c["valor"]) if celulas_avaliadas else None

    # Turmas prioritárias (menor para maior índice)
    turmas_criticas = sorted(
        [c for c in celulas_avaliadas if c["status"] in ("CRITICO", "ATENCAO")],
        key=lambda c: c["valor"],
    )[:15]

    # Média geral da rede + delta vs ciclo anterior
    media_rede = round(sum(todos_valores_rede) / len(todos_valores_rede), 2) if todos_valores_rede else None
    media_anterior = None
    if ciclo_anterior and medias_por_ciclo_acum.get(ciclo_anterior.id):
        vals_ant = medias_por_ciclo_acum[ciclo_anterior.id]
        media_anterior = round(sum(vals_ant) / len(vals_ant), 2)
    delta_rede = round(media_rede - media_anterior, 2) if (media_rede is not None and media_anterior is not None) else None

    # Evolução por ciclo
    evolucao_ciclos: List[Dict[str, Any]] = []
    for c in ciclos_ord_all:
        vals_c = medias_por_ciclo_acum.get(c.id, [])
        med_c = round(sum(vals_c) / len(vals_c), 2) if vals_c else None
        evolucao_ciclos.append(
            {
                "ciclo_id": c.id,
                "nome": c.nome,
                "ano_letivo": c.ano_letivo,
                "media": med_c,
                "media_fmt": formatar_valor_escala(med_c, c.escala_tipo or escala),
                "qtd_lancamentos": len(vals_c),
            }
        )

    # Visão por Professor (contextualizada: escolas, anos, média atual e evolução das turmas!)
    visao_professores: List[Dict[str, Any]] = []
    for fid, pinfo in sorted(profs_info.items(), key=lambda kv: kv[1]["nome"]):
        vals_p = []
        vals_p_ant = []
        escolas_set = set()
        anos_set = set()
        disciplinas_set = set()
        turmas_detalhe = []

        for l in pinfo["lotacoes"]:
            chave = (int(l["escola_id"]), int(l["ano_escolar"]))
            escolas_set.add(l["escola_nome"])
            anos_set.add(int(l["ano_escolar"]))
            disciplinas_set.add(l["disciplina"])
            val_c, _ = _valor_efetivo_comps(ind_por_celula_comp.get(chave, {}), comp_norm)
            val_a = ind_anterior_por_celula.get(chave)
            if val_c is not None:
                vals_p.append(val_c)
            if val_a is not None:
                vals_p_ant.append(val_a)
            turmas_detalhe.append(
                {
                    "escola_id": l["escola_id"],
                    "escola_nome": l["escola_nome"],
                    "ano_escolar": l["ano_escolar"],
                    "disciplina": l["disciplina"],
                    "turno": l["turno"],
                    "valor": round(val_c, 2) if val_c is not None else None,
                    "valor_fmt": formatar_valor_escala(val_c, escala),
                    "status": classificar_faixa(val_c, meta_rede, faixa_atencao),
                }
            )

        med_p = round(sum(vals_p) / len(vals_p), 2) if vals_p else None
        med_p_ant = round(sum(vals_p_ant) / len(vals_p_ant), 2) if vals_p_ant else None
        delta_p = round(med_p - med_p_ant, 2) if (med_p is not None and med_p_ant is not None) else None

        visao_professores.append(
            {
                "id": fid,
                "nome": pinfo["nome"],
                "funcao": pinfo["funcao"],
                "qtd_escolas": len(escolas_set),
                "multi_escola": len(escolas_set) > 1,
                "escolas_lista": sorted(escolas_set),
                "anos_resumo": formatar_anos_resumo(anos_set),
                "anos_lista": sorted(anos_set),
                "disciplinas": sorted(disciplinas_set),
                "media_turmas": med_p,
                "media_turmas_fmt": formatar_valor_escala(med_p, escala),
                "delta": delta_p,
                "status": classificar_faixa(med_p, meta_rede, faixa_atencao),
                "turmas": turmas_detalhe,
            }
        )

    visao_professores.sort(key=lambda p: (p["media_turmas"] is None, -(p["media_turmas"] or -1), p["nome"]))

    cobertura_pct = round((total_turmas_com_professor / total_turmas_ofertadas) * 100, 1) if total_turmas_ofertadas > 0 else 0.0

    return {
        "escala": escala,
        "meta_rede": meta_rede,
        "meta_rede_fmt": formatar_valor_escala(meta_rede, escala),
        "faixa_atencao": faixa_atencao,
        "componente_filtro": comp_norm,
        "componente_label": COMPONENTES_LABELS.get(comp_norm, comp_norm),
        "kpis": {
            "media_rede": media_rede,
            "media_rede_fmt": formatar_valor_escala(media_rede, escala),
            "delta_rede": delta_rede,
            "status_rede": classificar_faixa(media_rede, meta_rede, faixa_atencao),
            "total_escolas": len(escolas),
            "escolas_avaliadas": len(ranking_escolas),
            "turmas_avaliadas": len(celulas_avaliadas),
            "turmas_criticas_qtd": sum(1 for c in celulas_avaliadas if c["status"] == "CRITICO"),
            "turmas_meta_qtd": sum(1 for c in celulas_avaliadas if c["status"] == "META"),
            "maior_celula": maior_celula,
            "menor_celula": menor_celula,
            "ano_mais_dificuldade": ano_mais_dificuldade,
            "ano_melhor_indice": ano_melhor_indice,
            "total_professores_mapeados": len(visao_professores),
            "professores_multi_escola": sum(1 for p in visao_professores if p["multi_escola"]),
            "total_turmas_ofertadas": total_turmas_ofertadas,
            "total_turmas_com_professor": total_turmas_com_professor,
            "turmas_sem_professor_qtd": len(turmas_sem_professor),
            "cobertura_docente_pct": cobertura_pct,
        },
        "heatmap_linhas": heatmap_linhas,
        "ranking_escolas": ranking_escolas,
        "desempenho_por_ano": desempenho_por_ano,
        "evolucao_ciclos": evolucao_ciclos,
        "turmas_criticas": turmas_criticas,
        "turmas_sem_professor": turmas_sem_professor,
        "visao_professores": visao_professores,
    }


def gerar_excel_indicadores_bytes(dados: Dict[str, Any], ciclo_nome: str, secretaria_nome: str) -> bytes:
    """Exporta planilha Excel executiva (.xlsx via xlsxwriter) com 3 abas."""
    out = io.BytesIO()
    wb = xlsxwriter.Workbook(out, {"in_memory": True})

    fmt_title = wb.add_format({"bold": True, "font_size": 12, "font_color": "#0B3D2E"})
    fmt_hdr = wb.add_format({
        "bold": True, "font_size": 10, "font_color": "#FFFFFF",
        "bg_color": "#0B3D2E", "align": "center", "valign": "vcenter", "border": 1,
    })
    fmt_cell = wb.add_format({"border": 1, "font_size": 9.5, "valign": "vcenter"})
    fmt_ctr = wb.add_format({"border": 1, "font_size": 9.5, "align": "center", "valign": "vcenter"})
    fmt_meta = wb.add_format({"border": 1, "font_size": 9.5, "bold": True, "align": "center", "bg_color": "#DCFCE7", "font_color": "#14532D"})
    fmt_atencao = wb.add_format({"border": 1, "font_size": 9.5, "bold": True, "align": "center", "bg_color": "#FEF9C3", "font_color": "#854D0E"})
    fmt_critico = wb.add_format({"border": 1, "font_size": 9.5, "bold": True, "align": "center", "bg_color": "#FEE2E2", "font_color": "#991B1B"})

    def _fmt_status(st: str):
        if st == "META":
            return fmt_meta
        if st == "ATENCAO":
            return fmt_atencao
        if st == "CRITICO":
            return fmt_critico
        return fmt_ctr

    # ABA 1: Resumo por Escola (Ranking)
    ws1 = wb.add_worksheet("Resumo por Escola")
    ws1.merge_range("A1:H1", f"INDICADORES EDUCACIONAIS — {secretaria_nome} — {ciclo_nome} ({dados['componente_label']})", fmt_title)
    headers1 = ["Posição", "Escola", "Anos Ofertados", "Média Geral", "Situação", "Turmas Avaliadas", "Professores Vinculados", "Alunos Avaliados"]
    for col_idx, h in enumerate(headers1):
        ws1.write(2, col_idx, h, fmt_hdr)
    ws1.set_row(2, 22)

    for r_offset, esc in enumerate(dados["ranking_escolas"], start=1):
        row_idx = 2 + r_offset
        st_fmt = _fmt_status(esc["status"])
        ws1.write(row_idx, 0, r_offset, fmt_ctr)
        ws1.write(row_idx, 1, esc["escola_nome"], fmt_cell)
        ws1.write(row_idx, 2, esc["anos_ofertados_resumo"], fmt_ctr)
        ws1.write(row_idx, 3, esc["media"], st_fmt)
        ws1.write(row_idx, 4, esc["status"], st_fmt)
        ws1.write(row_idx, 5, esc["turmas_avaliadas"], fmt_ctr)
        ws1.write(row_idx, 6, esc["qtd_professores"], fmt_ctr)
        ws1.write(row_idx, 7, esc["alunos_avaliados"], fmt_ctr)

    for col_idx, w in enumerate([10, 42, 22, 14, 14, 18, 22, 18]):
        ws1.set_column(col_idx, col_idx, w)

    # ABA 2: Detalhamento Escola × Ano × Professores
    ws2 = wb.add_worksheet("Escola x Ano x Prof")
    headers2 = ["Escola", "Ano Escolar", "Índice", "Situação", "Evolução", "% Proficiente", "% Abaixo Básico", "Professores Lotados", "Observação Pedagógica"]
    for col_idx, h in enumerate(headers2):
        ws2.write(0, col_idx, h, fmt_hdr)
    ws2.set_row(0, 22)

    r2 = 1
    for linha in dados["heatmap_linhas"]:
        for ano in ANOS_ESCOLARES:
            cel = linha["celulas"][ano]
            if cel["status"] == "NAO_OFERTADO":
                continue
            profs_txt = "; ".join(
                f"{p['nome']} ({p['disciplina']})" + (" [Multi-Escola]" if p["multi_escola"] else "")
                for p in cel["professores"]
            ) or "SEM PROFESSOR VINCULADO"
            st_fmt = _fmt_status(cel["status"])
            ws2.write(r2, 0, linha["escola_nome"], fmt_cell)
            ws2.write(r2, 1, cel["ano_label"], fmt_ctr)
            ws2.write(r2, 2, cel["valor"] if cel["valor"] is not None else "", st_fmt)
            ws2.write(r2, 3, cel["status"], st_fmt)
            ws2.write(r2, 4, cel["delta"] if cel["delta"] is not None else "", fmt_ctr)
            ws2.write(r2, 5, cel["pct_proficiente"] if cel["pct_proficiente"] is not None else "", fmt_ctr)
            ws2.write(r2, 6, cel["pct_abaixo_basico"] if cel["pct_abaixo_basico"] is not None else "", fmt_ctr)
            ws2.write(r2, 7, profs_txt, fmt_cell)
            ws2.write(r2, 8, cel["observacao"], fmt_cell)
            r2 += 1

    for col_idx, w in enumerate([38, 13, 11, 13, 11, 14, 15, 45, 38]):
        ws2.set_column(col_idx, col_idx, w)

    # ABA 3: Professores (Visão Multi-Escola)
    ws3 = wb.add_worksheet("Professores e Turmas")
    headers3 = ["Professor", "Cargo", "Multi-Escola?", "Escolas Vinculadas", "Anos Escolares", "Disciplinas", "Média das Turmas", "Evolução"]
    for col_idx, h in enumerate(headers3):
        ws3.write(0, col_idx, h, fmt_hdr)
    ws3.set_row(0, 22)

    for idx_p, p in enumerate(dados["visao_professores"], start=1):
        ws3.write(idx_p, 0, p["nome"], fmt_cell)
        ws3.write(idx_p, 1, p["funcao"], fmt_cell)
        ws3.write(idx_p, 2, "SIM" if p["multi_escola"] else "NÃO", fmt_ctr)
        ws3.write(idx_p, 3, ", ".join(p["escolas_lista"]), fmt_cell)
        ws3.write(idx_p, 4, p["anos_resumo"], fmt_ctr)
        ws3.write(idx_p, 5, ", ".join(p["disciplinas"]), fmt_cell)
        ws3.write(idx_p, 6, p["media_turmas"] if p["media_turmas"] is not None else "", _fmt_status(p["status"]))
        ws3.write(idx_p, 7, p["delta"] if p["delta"] is not None else "", fmt_ctr)

    for col_idx, w in enumerate([36, 26, 14, 40, 20, 28, 16, 12]):
        ws3.set_column(col_idx, col_idx, w)

    wb.close()
    return out.getvalue()
