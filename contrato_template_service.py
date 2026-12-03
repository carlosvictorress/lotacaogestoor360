"""
Serviço Central de Gestores/Secretários & Modelos de Contrato por Secretaria — Gestoor360
==========================================================================================
Fornece:
1. Modelo de Contrato padrão parametrizado por Secretaria (com substituição segura
   de variáveis {{...}} sem SSTI/eval).
2. Renderização unificada para HTML (contrato_documento.html / gestoor_sign_assinar.html)
   e PDF determinístico (gestoor_sign_pdf.py), garantindo imutabilidade via snapshot JSON.
3. Montagem canônica do bloco de assinatura oficial do Gestor/Secretário titular para
   todos os relatórios, contratos, folhas de pagamento, frequência, pareceres e fichas.
4. Validação segura de uploads em Base64 (assinatura digitalizada, timbre e PDF do ato).
"""

from __future__ import annotations

import base64
import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

MAX_IMG_BYTES = 2 * 1024 * 1024   # 2 MB (assinatura / timbre)
MAX_ATO_BYTES = 4 * 1024 * 1024   # 4 MB (PDF/foto do decreto ou portaria)

ALLOWED_IMG_EXTS = {
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "webp": "image/webp",
}

ALLOWED_ATO_EXTS = {
    **ALLOWED_IMG_EXTS,
    "pdf": "application/pdf",
}

VARIAVEIS_CONTRATO: List[Dict[str, str]] = [
    {"key": "num_contrato", "label": "Nº Contrato", "exemplo": "045/2026"},
    {"key": "ano_exercicio", "label": "Exercício", "exemplo": "2026"},
    {"key": "municipio_nome", "label": "Município", "exemplo": "Município de Valença do Piauí"},
    {"key": "secretaria_nome", "label": "Secretaria", "exemplo": "SECRETARIA MUNICIPAL DE SAÚDE"},
    {"key": "secretaria_cnpj", "label": "CNPJ", "exemplo": "06.095.146/0001-44"},
    {"key": "secretaria_endereco", "label": "Endereço Sede", "exemplo": "Rua Epaminondas Nogueira, nº 1425, Valença do Piauí-PI"},
    {"key": "representante_tratamento", "label": "Tratamento Gestor", "exemplo": "Sr.(a)"},
    {"key": "representante_nome", "label": "Nome Secretário(a)", "exemplo": "MARIA JOSÉ DA SILVA"},
    {"key": "representante_cargo", "label": "Cargo Gestor", "exemplo": "Secretário(a) Municipal"},
    {"key": "representante_rg_cpf", "label": "CPF/RG Gestor", "exemplo": "000.000.000-00"},
    {"key": "representante_endereco", "label": "Endereço Gestor", "exemplo": "Centro, Valença do Piauí-PI"},
    {"key": "representante_ato_nomeacao", "label": "Ato de Nomeação", "exemplo": "Decreto nº 012/2025"},
    {"key": "contratado_nome", "label": "Nome Servidor", "exemplo": "JOÃO CARLOS OLIVEIRA"},
    {"key": "contratado_cpf", "label": "CPF Servidor", "exemplo": "111.222.333-44"},
    {"key": "contratado_rg", "label": "RG Servidor", "exemplo": "1234567 SSP/PI"},
    {"key": "contratado_nacionalidade", "label": "Nacionalidade", "exemplo": "brasileiro(a)"},
    {"key": "contratado_naturalidade", "label": "Naturalidade", "exemplo": "piauiense"},
    {"key": "contratado_estado_civil", "label": "Estado Civil", "exemplo": "solteiro(a)"},
    {"key": "contratado_endereco", "label": "Endereço Servidor", "exemplo": "Rua Projetada, nº 100, Centro"},
    {"key": "funcao_nome", "label": "Cargo / Função", "exemplo": "TÉCNICO DE ENFERMAGEM"},
    {"key": "local_trabalho_nome", "label": "Local de Trabalho", "exemplo": "UBS CENTRO"},
    {"key": "remuneracao_formatada", "label": "Remuneração (R$)", "exemplo": "R$ 1.621,00"},
    {"key": "remuneracao_extenso", "label": "Valor por Extenso", "exemplo": "um mil seiscentos e vinte e um reais"},
    {"key": "jornada_trabalho", "label": "Jornada", "exemplo": "40 horas semanais"},
    {"key": "dt_inicio_extenso", "label": "Início (Extenso)", "exemplo": "02 de janeiro de 2026"},
    {"key": "dt_termino_extenso", "label": "Término (Extenso)", "exemplo": "31 de dezembro de 2026"},
    {"key": "dt_termino_formatada", "label": "Término (Data)", "exemplo": "31/12/2026"},
    {"key": "dt_assinatura_extenso", "label": "Data Assinatura (Extenso)", "exemplo": "02 de janeiro de 2026"},
    {"key": "dt_assinatura_formatada", "label": "Data Assinatura", "exemplo": "02/01/2026"},
]

_VAR_PATTERN = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}")


def _dotacao_sugerida_por_secretaria(sec_nome: str) -> str:
    n = (sec_nome or "").upper()
    if "EDUCA" in n or "SEME" in n:
        return (
            "As despesas decorrentes do presente contrato correrão por conta de recursos orçamentários "
            "consignados no Orçamento Anual do Município do exercício de {{ano_exercicio}}, mais especificamente "
            "dos recursos do Fundo Nacional de Desenvolvimento da Educação (FUNDEB); Fundo de Participação dos "
            "Municípios (FPM); do Imposto sobre a Propriedade de Veículos Automotores (IPVA); do Imposto sobre a "
            "Circulação de Mercadorias e Serviços (ICMS) e da Arrecadação Própria do Município."
        )
    if "SAÚD" in n or "SAUD" in n or "SMS" in n:
        return (
            "As despesas decorrentes do presente contrato correrão por conta de recursos orçamentários "
            "consignados no Orçamento Anual do Município do exercício de {{ano_exercicio}}, vinculados ao "
            "Fundo Municipal de Saúde (FMS), transferências do Sistema Único de Saúde (SUS), Fundo de Participação "
            "dos Municípios (FPM) e Arrecadação Própria do Município."
        )
    if "ASSIST" in n or "SOCIAL" in n or "SMAS" in n:
        return (
            "As despesas decorrentes do presente contrato correrão por conta de recursos orçamentários "
            "consignados no Orçamento Anual do Município do exercício de {{ano_exercicio}}, vinculados ao "
            "Fundo Municipal de Assistência Social (FMAS), transferências do SUAS, Fundo de Participação dos "
            "Municípios (FPM) e Arrecadação Própria do Município."
        )
    return (
        "As despesas decorrentes do presente contrato correrão por conta de dotações orçamentárias próprias "
        "consignadas no Orçamento Anual do Município do exercício de {{ano_exercicio}}, vinculadas à "
        "{{secretaria_nome}}, Fundo de Participação dos Municípios (FPM) e Arrecadação Própria do Município."
    )


def modelo_padrao_para_secretaria(secretaria: Any = None, municipio: Any = None) -> Dict[str, Any]:
    """Gera o modelo de contrato estruturado padrão adaptado à Secretaria informada."""
    sec_nome = getattr(secretaria, "nome", None) or "SECRETARIA MUNICIPAL"
    mun_nome = getattr(municipio, "nome", None) or "Município de Valença do Piauí"
    mun_uf = getattr(municipio, "uf", None) or "PI"
    cidade_limpa = re.sub(r"^Munic[ií]pio\s+de\s+", "", mun_nome, flags=re.IGNORECASE).strip() or "Valença do Piauí"
    dotacao = _dotacao_sugerida_por_secretaria(sec_nome)

    return {
        "titulo": "CONTRATO ADMINISTRATIVO Nº {{num_contrato}}",
        "ementa": (
            "CONTRATO DE PRESTAÇÃO DE SERVIÇOS TEMPORÁRIO FIRMADO ENTRE O {{municipio_nome}} – "
            "{{secretaria_nome}} E {{contratado_nome}} PARA ATUAÇÃO COMO {{funcao_nome}}, "
            "NOS TERMOS DO ART. 37, INCISO IX DA CONSTITUIÇÃO FEDERAL."
        ),
        "preambulo": (
            "Pelo presente instrumento particular, de um lado o {{municipio_nome}} – {{secretaria_nome}}, "
            "CNPJ de Nº {{secretaria_cnpj}}, com sede na {{secretaria_endereco}}, representada neste ato "
            "pelo(a) {{representante_cargo}} {{representante_tratamento}} {{representante_nome}}, "
            "nomeado(a) conforme {{representante_ato_nomeacao}}, CPF/RG de nº {{representante_rg_cpf}}, "
            "residente e domiciliado(a) na {{representante_endereco}}, doravante denominado CONTRATANTE, "
            "e de outro lado o(a) Sr(a). {{contratado_nome}}, {{contratado_nacionalidade}}, "
            "{{contratado_naturalidade}}, {{contratado_estado_civil}}, inscrito(a) com RG nº {{contratado_rg}} "
            "e CPF nº {{contratado_cpf}}, residente e domiciliado(a) na {{contratado_endereco}}, doravante "
            "denominado CONTRATADO têm, entre si, justo e contratado, com base no que dispõe o Art. 37, "
            "inciso IX da Constituição Federal, mediante as cláusulas e condições que seguem:"
        ),
        "clausulas": [
            {
                "titulo": "1 – DO OBJETO",
                "corpo": (
                    "CLÁUSULA PRIMEIRA – O objeto do presente contrato é a contratação do Servidor Temporário para "
                    "atender ao Excepcional Interesse Público, para a prestação de serviços na função de "
                    "{{funcao_nome}}, atendidas as determinações da {{secretaria_nome}}, conforme Constituição "
                    "Federal, artigo 37, inciso IX.\n"
                    "PARÁGRAFO ÚNICO – Os trabalhos serão desenvolvidos em estrita observância às cláusulas deste "
                    "contrato, principalmente no tocante às obrigações do CONTRATADO."
                ),
            },
            {
                "titulo": "2 – DO PREÇO",
                "corpo": (
                    "CLÁUSULA SEGUNDA – A CONTRATANTE pagará ao CONTRATADO o valor mensal de "
                    "{{remuneracao_formatada}} ({{remuneracao_extenso}}).\n"
                    "Pelos serviços contratados, estando incluídos nos mesmos todos os insumos, taxas, encargos "
                    "e demais despesas."
                ),
            },
            {
                "titulo": "3 – DA JORNADA DE TRABALHO",
                "corpo": (
                    "CLÁUSULA TERCEIRA – A jornada de trabalho do CONTRATADO durante a vigência do presente "
                    "contrato é de {{jornada_trabalho}}."
                ),
            },
            {
                "titulo": "4 – DO PRAZO",
                "corpo": (
                    "CLÁUSULA QUARTA – O contratado trabalhará em caráter de excepcionalidade, contados a partir "
                    "de {{dt_inicio_extenso}} a {{dt_termino_extenso}}.\n"
                    "PARÁGRAFO ÚNICO – O presente contrato poderá ser rescindido a qualquer tempo por acordo entre "
                    "as partes, ou unilateralmente pela CONTRATANTE no caso de o CONTRATADO deixar de cumprir "
                    "qualquer uma das suas cláusulas, devendo prevalecer em todos os casos o interesse público."
                ),
            },
            {
                "titulo": "5 – DA EXECUÇÃO DOS SERVIÇOS",
                "corpo": (
                    "CLÁUSULA QUINTA – Na execução dos serviços o CONTRATADO se obriga a respeitar, rigorosamente, "
                    "durante o período de vigência deste contrato as normas de higiene e segurança, por cujos "
                    "encargos responderá unilateralmente, devendo observar também os requisitos de qualidade, "
                    "determinados pelo CONTRATANTE, através do setor responsável pela fiscalização, aprovação e "
                    "liberação do serviço.\n"
                    "PARÁGRAFO ÚNICO – O CONTRATADO, sem prejuízo de sua responsabilidade, deverá comunicar à "
                    "fiscalização do CONTRATANTE, por escrito, qualquer anormalidade verificada na execução ou no "
                    "controle dos serviços, bem como qualquer fato que possa colocar em risco a segurança e a "
                    "qualidade dos mesmos e sua execução dentro do prazo pactuado."
                ),
            },
            {
                "titulo": "6 – DAS OBRIGAÇÕES DO CONTRATANTE",
                "corpo": (
                    "CLÁUSULA SEXTA – São obrigações da CONTRATANTE:\n"
                    "I - Fornecer elementos necessários à realização do objeto deste contrato;\n"
                    "II - Receber os serviços, procedendo-lhe a vistoria necessária e compatível com o objeto deste;\n"
                    "III - Efetuar a retenção da contribuição previdenciária obrigatória sobre sua remuneração, para os fins da Lei 8212/91 e Lei 8213/91."
                ),
            },
            {
                "titulo": "7 – DAS OBRIGAÇÕES DO CONTRATADO",
                "corpo": (
                    "CLÁUSULA SÉTIMA – São obrigações do CONTRATADO:\n"
                    "I - Todas as despesas referentes ao objeto deste contrato, mão de obra, locomoção, seguro de acidente, impostos federais, estaduais e municipais, contribuições previdenciárias, encargos trabalhistas e quaisquer outras que forem devidas, relativamente à execução dos serviços ora contratados;\n"
                    "II - Executar os serviços ora contratados com esmero e dentro da melhor técnica, responsabilizando-se por quaisquer erros, falhas ou imperfeições que porventura ocorram;\n"
                    "III - Responsabilizar-se pelos danos causados diretamente à Administração ou a terceiros, decorrentes de seus serviços;\n"
                    "IV - Sujeitar-se à mais ampla e irrestrita fiscalização por parte do CONTRATANTE, prestando todos os esclarecimentos solicitados e atendendo às reclamações formuladas."
                ),
            },
            {
                "titulo": "8 – DA DOTAÇÃO ORÇAMENTÁRIA",
                "corpo": f"CLÁUSULA OITAVA – {dotacao}",
            },
            {
                "titulo": "9 – DAS PENALIDADES",
                "corpo": (
                    "CLÁUSULA NONA – Se o CONTRATADO não satisfazer os compromissos assumidos serão aplicadas as "
                    "penalidades previstas na Lei Municipal n.º 861/97 (Estatuto dos Servidores Públicos Municipais)."
                ),
            },
            {
                "titulo": "10 – DA RESCISÃO",
                "corpo": (
                    "CLÁUSULA DÉCIMA – Este contrato estará rescindido, automaticamente:\n"
                    "a) No final do prazo estipulado na Cláusula Quarta, desde que não tenha ocorrido prorrogação;\n"
                    "b) Se a parte CONTRATADA incidir em qualquer das faltas arroladas no Estatuto dos Servidores Públicos Municipais."
                ),
            },
            {
                "titulo": "11 – DAS DISPOSIÇÕES GERAIS",
                "corpo": (
                    "CLÁUSULA DÉCIMA PRIMEIRA – Além das cláusulas que compõem o presente contrato, ficam sujeitos "
                    "também às normas previstas na Lei Municipal n.º 861/97 (Estatuto dos Servidores Públicos Municipais).\n"
                    "PARÁGRAFO PRIMEIRO – O CONTRATADO assume exclusiva responsabilidade pelo cumprimento de todas as "
                    "obrigações decorrentes da execução deste contrato, sejam estas de natureza trabalhistas, "
                    "previdenciária, civil ou fiscal, inexistindo solidariedade do CONTRATANTE relativamente a esses "
                    "encargos, inclusive os que eventualmente advirem de prejuízos causados a terceiros.\n"
                    "PARÁGRAFO SEGUNDO – O CONTRATADO assumirá inteira responsabilidade por todos os prejuízos que "
                    "venha, dolosa ou culposamente, causar ao Município quando da prestação dos serviços.\n"
                    "PARÁGRAFO TERCEIRO – O CONTRATADO prestará todos os esclarecimentos que forem solicitados pelo "
                    "Município, cujas reclamações se obriga a atender prontamente.\n"
                    "PARÁGRAFO QUARTO – No caso de recusa no atendimento de qualquer reclamação, independentemente das "
                    "sanções cabíveis, o Município poderá confiar a outrem a prestação dos serviços não executados, "
                    "notificando brevemente ao CONTRATADO."
                ),
            },
            {
                "titulo": "12 – DO FORO",
                "corpo": (
                    f"CLÁUSULA DÉCIMA SEGUNDA – Fica eleito o FORO da Comarca de {cidade_limpa} – {mun_uf}, "
                    "com expressa renúncia de qualquer outro, para serem dirimidas quaisquer dúvidas pertinentes "
                    "ao presente contrato.\n"
                    "As partes firmam o presente instrumento em 02 (duas) vias de igual teor e forma, obrigando-se "
                    "por si e seus sucessores ao fiel cumprimento do que ora ficou ajustado."
                ),
            },
        ],
        "extrato_texto": (
            "CONTRATANTE: {{municipio_nome}} – {{secretaria_nome}}. "
            "CONTRATADO: {{contratado_nome}}. "
            "OBJETO: Prestação de serviços na função de {{funcao_nome}}, atendidas as determinações da {{secretaria_nome}}. "
            f"RECURSOS: {dotacao} "
            "VALOR: {{remuneracao_formatada}} ({{remuneracao_extenso}}) mensais. "
            "VIGÊNCIA: {{dt_termino_formatada}}. "
            "DATA DA ASSINATURA: {{dt_assinatura_formatada}}."
        ),
        "local_assinatura_cidade": f"{cidade_limpa}/{mun_uf}",
        "timbre_b64": None,
    }


def serializar_modelo_para_dict(modelo_obj: Any, secretaria: Any = None, municipio: Any = None) -> Dict[str, Any]:
    """Converte um registro ModeloContratoSecretaria (ou None) em dicionário canônico."""
    padrao = modelo_padrao_para_secretaria(secretaria, municipio)
    if not modelo_obj:
        return padrao
    try:
        clausulas = json.loads(modelo_obj.clausulas_json or "[]")
        if not isinstance(clausulas, list) or not clausulas:
            clausulas = padrao["clausulas"]
    except Exception:
        clausulas = padrao["clausulas"]

    return {
        "titulo": (modelo_obj.titulo or "").strip() or padrao["titulo"],
        "ementa": (modelo_obj.ementa or "").strip() or padrao["ementa"],
        "preambulo": (modelo_obj.preambulo or "").strip() or padrao["preambulo"],
        "clausulas": clausulas,
        "extrato_texto": (modelo_obj.extrato_texto or "").strip() or padrao["extrato_texto"],
        "local_assinatura_cidade": (modelo_obj.local_assinatura_cidade or "").strip() or padrao["local_assinatura_cidade"],
        "timbre_b64": getattr(modelo_obj, "timbre_b64", None) or None,
    }


def renderizar_texto_variaveis(texto: str, contexto: Dict[str, Any]) -> str:
    """Substitui com segurança apenas tokens {{chave}} presentes no contexto (sem eval/SSTI)."""
    if not texto:
        return ""

    def _repl(match):
        key = match.group(1)
        val = contexto.get(key)
        if val is None or str(val).strip() == "":
            return "________________" if key.startswith("representante_") else ""
        return str(val)

    return _VAR_PATTERN.sub(_repl, str(texto))


def renderizar_modelo_contrato(modelo_dict: Dict[str, Any], contexto: Dict[str, Any]) -> Dict[str, Any]:
    """Renderiza todas as seções do modelo com os dados reais do contrato."""
    clausulas_render = []
    for cl in modelo_dict.get("clausulas") or []:
        tit = renderizar_texto_variaveis(cl.get("titulo") or "", contexto).strip()
        corpo = renderizar_texto_variaveis(cl.get("corpo") or "", contexto)
        linhas = [ln.strip() for ln in corpo.splitlines() if ln.strip()]
        if tit or linhas:
            clausulas_render.append({"titulo": tit, "paragrafos": linhas})

    return {
        "titulo": renderizar_texto_variaveis(modelo_dict.get("titulo") or "", contexto).strip(),
        "ementa": renderizar_texto_variaveis(modelo_dict.get("ementa") or "", contexto).strip(),
        "preambulo": renderizar_texto_variaveis(modelo_dict.get("preambulo") or "", contexto).strip(),
        "clausulas": clausulas_render,
        "extrato_texto": renderizar_texto_variaveis(modelo_dict.get("extrato_texto") or "", contexto).strip(),
        "local_assinatura_cidade": renderizar_texto_variaveis(
            modelo_dict.get("local_assinatura_cidade") or "Valença do Piauí/PI", contexto
        ).strip(),
        "timbre_b64": modelo_dict.get("timbre_b64") or None,
    }


def contexto_exemplo_previa(secretaria: Any = None, municipio: Any = None, gestor: Any = None) -> Dict[str, Any]:
    """Gera contexto de exemplo realista para o botão 'Pré-visualizar Contrato' nas Configurações."""
    ctx = {v["key"]: v["exemplo"] for v in VARIAVEIS_CONTRATO}
    if municipio:
        ctx["municipio_nome"] = municipio.nome or ctx["municipio_nome"]
        ctx["municipio_uf"] = municipio.uf or "PI"
        if municipio.cnpj:
            ctx["secretaria_cnpj"] = municipio.cnpj
        if municipio.endereco:
            ctx["secretaria_endereco"] = municipio.endereco
    if secretaria:
        ctx["secretaria_nome"] = secretaria.nome or ctx["secretaria_nome"]
        if secretaria.cnpj:
            ctx["secretaria_cnpj"] = secretaria.cnpj
        if secretaria.endereco:
            ctx["secretaria_endereco"] = secretaria.endereco
        if secretaria.secretario_nome:
            ctx["representante_nome"] = secretaria.secretario_nome
        if secretaria.secretario_cargo:
            ctx["representante_cargo"] = secretaria.secretario_cargo
        if secretaria.secretario_cpf:
            ctx["representante_rg_cpf"] = secretaria.secretario_cpf
        if secretaria.secretario_portaria:
            ctx["representante_ato_nomeacao"] = secretaria.secretario_portaria
    if gestor:
        ctx["representante_tratamento"] = gestor.tratamento or "Sr.(a)"
        ctx["representante_nome"] = gestor.nome_completo or ctx["representante_nome"]
        ctx["representante_cargo"] = gestor.cargo_oficial or ctx["representante_cargo"]
        rg_cpf = " / ".join(x for x in [gestor.cpf, gestor.rg] if x)
        if rg_cpf:
            ctx["representante_rg_cpf"] = rg_cpf
        if gestor.endereco:
            ctx["representante_endereco"] = gestor.endereco
        ato = formatar_ato_nomeacao(gestor)
        if ato:
            ctx["representante_ato_nomeacao"] = ato
    return ctx


def formatar_ato_nomeacao(gestor: Any) -> str:
    if not gestor:
        return ""
    partes = []
    tipo = (getattr(gestor, "tipo_ato_nomeacao", None) or "").strip()
    num = (getattr(gestor, "numero_ato_nomeacao", None) or "").strip()
    dt_nom = getattr(gestor, "data_nomeacao", None)
    dom = (getattr(gestor, "diario_oficial_ref", None) or "").strip()

    if tipo and num:
        if tipo.upper() in num.upper():
            partes.append(num)
        else:
            partes.append(f"{tipo.title()} nº {num}")
    elif num:
        partes.append(num)
    if dt_nom:
        try:
            partes.append(f"de {dt_nom.strftime('%d/%m/%Y')}")
        except Exception:
            pass
    if dom:
        partes.append(f"({dom})")
    return " ".join(partes).strip()


def montar_dict_assinatura_gestor(
    gestor: Any = None,
    secretaria: Any = None,
    municipio: Any = None,
    cfg_sign: Any = None,
) -> Dict[str, Any]:
    """
    Constrói o bloco canônico de assinatura oficial para todos os relatórios e contratos.
    Prioriza o GestorSecretaria titular ativo da pasta; faz fallback automático para os campos
    da Secretaria e para a assinatura municipal do Gestoor Sign.
    """
    sec_nome = getattr(secretaria, "nome", None) or "Secretaria Municipal"
    mun_nome = getattr(municipio, "nome", None) or "Prefeitura Municipal"

    if gestor:
        trat = (gestor.tratamento or "").strip()
        nome = (gestor.nome_completo or "").strip()
        nome_exib = f"{trat} {nome}".strip() if trat and not nome.upper().startswith(trat.upper()) else nome
        cargo = (gestor.cargo_oficial or getattr(secretaria, "secretario_cargo", None) or f"Secretário(a) — {sec_nome}").strip()
        ato_resumo = formatar_ato_nomeacao(gestor)
        linha1 = (gestor.carimbo_linha1 or cargo).strip()
        linha2 = (gestor.carimbo_linha2 or ato_resumo or sec_nome).strip()
        rg_cpf = " • ".join(x for x in [f"CPF {gestor.cpf}" if gestor.cpf else "", f"RG {gestor.rg}" if gestor.rg else ""] if x)

        assin_b64 = gestor.assinatura_b64 or (getattr(cfg_sign, "assinatura_secretaria_b64", None) if cfg_sign else None)
        return {
            "tem_gestor": True,
            "gestor_id": gestor.id,
            "tratamento": trat or "Sr.(a)",
            "nome_completo": nome,
            "nome_exibicao": nome_exib,
            "cargo_oficial": cargo,
            "cpf": gestor.cpf or "",
            "rg": gestor.rg or "",
            "rg_cpf": rg_cpf or (gestor.cpf or ""),
            "endereco": gestor.endereco or (getattr(secretaria, "endereco", None) or ""),
            "ato_nomeacao_resumo": ato_resumo,
            "diario_oficial_ref": gestor.diario_oficial_ref or "",
            "assinatura_b64": assin_b64,
            "usar_em_relatorios": bool(gestor.usar_em_relatorios),
            "usar_em_contratos": bool(gestor.usar_em_contratos),
            "carimbo_linha1": linha1,
            "carimbo_linha2": linha2,
            "secretaria_nome": sec_nome,
            "municipio_nome": mun_nome,
        }

    # Fallback compatível com Secretarias já cadastradas sem GestorSecretaria detalhado
    nome_fb = (getattr(secretaria, "secretario_nome", None) or "").strip()
    cargo_fb = (getattr(secretaria, "secretario_cargo", None) or f"Secretário(a) — {sec_nome}").strip()
    port_fb = (getattr(secretaria, "secretario_portaria", None) or "").strip()
    assin_fb = getattr(cfg_sign, "assinatura_secretaria_b64", None) if cfg_sign else None

    return {
        "tem_gestor": bool(nome_fb),
        "gestor_id": None,
        "tratamento": "Sr.(a)",
        "nome_completo": nome_fb,
        "nome_exibicao": nome_fb or sec_nome,
        "cargo_oficial": cargo_fb,
        "cpf": getattr(secretaria, "secretario_cpf", None) or "",
        "rg": "",
        "rg_cpf": getattr(secretaria, "secretario_cpf", None) or "",
        "endereco": getattr(secretaria, "endereco", None) or (getattr(municipio, "endereco", None) or ""),
        "ato_nomeacao_resumo": port_fb,
        "diario_oficial_ref": "",
        "assinatura_b64": assin_fb,
        "usar_em_relatorios": True,
        "usar_em_contratos": True,
        "carimbo_linha1": cargo_fb,
        "carimbo_linha2": port_fb or sec_nome,
        "secretaria_nome": sec_nome,
        "municipio_nome": mun_nome,
    }


def validar_imagem_upload_b64(file_storage: Any, max_bytes: int = MAX_IMG_BYTES) -> Optional[str]:
    if not file_storage or not getattr(file_storage, "filename", ""):
        return None
    nome = os.path.basename(file_storage.filename.strip())
    ext = nome.rsplit(".", 1)[-1].lower() if "." in nome else ""
    if ext not in ALLOWED_IMG_EXTS:
        raise ValueError("Envie uma imagem válida em PNG, JPG ou WebP.")
    raw = file_storage.read()
    if not raw:
        return None
    if len(raw) > max_bytes:
        raise ValueError("A imagem ultrapassa o limite máximo de 2 MB.")
    mime = ALLOWED_IMG_EXTS[ext]
    return f"data:{mime};base64,{base64.b64encode(raw).decode('ascii')}"


def validar_anexo_ato_b64(file_storage: Any, max_bytes: int = MAX_ATO_BYTES) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    if not file_storage or not getattr(file_storage, "filename", ""):
        return None, None, None
    nome = os.path.basename(file_storage.filename.strip())
    ext = nome.rsplit(".", 1)[-1].lower() if "." in nome else ""
    if ext not in ALLOWED_ATO_EXTS:
        raise ValueError("Formato inválido para o ato de nomeação. Envie PDF, PNG, JPG ou WebP.")
    raw = file_storage.read()
    if not raw:
        return None, None, None
    if len(raw) > max_bytes:
        raise ValueError("O arquivo do ato de nomeação ultrapassa o limite máximo de 4 MB.")
    return nome[:180], ALLOWED_ATO_EXTS[ext], base64.b64encode(raw).decode("ascii")
