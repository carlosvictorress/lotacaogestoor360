/**
 * Central Estruturada por Secretaria — Configurações do Gestoor360
 * Gerencia via AJAX (/api/secretaria/<id>/estrutura):
 * 1. Dossiê Completo do Gestor / Secretário + Assinatura Oficial + Histórico
 * 2. Funções isoladas por Secretaria
 * 3. Locais de Trabalho isolados por Secretaria
 * 4. Editor Estruturado de Modelo de Contrato com chips clicáveis de variáveis
 */
(function (window) {
    'use strict';

    let activeSecId = null;
    let activeSubTab = 'gestor';
    let currentData = null;
    let lastFocusedField = null;
    let clausulasState = [];

    const CAN_EDIT_GESTOR = Boolean(window.CFG_PERMS && window.CFG_PERMS.manage_gestor);
    const CAN_EDIT_MODELO = Boolean(window.CFG_PERMS && window.CFG_PERMS.manage_modelo);
    const CAN_DELETE = Boolean(window.CFG_PERMS && window.CFG_PERMS.can_delete);
    const IS_GLOBAL = Boolean(window.CFG_PERMS && window.CFG_PERMS.is_global);

    function escHtml(str) {
        return String(str == null ? '' : str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function trocarSubAbaSecretaria(tabName) {
        activeSubTab = tabName;
        ['gestor', 'funcoes', 'locais', 'contrato'].forEach((t) => {
            const pane = document.getElementById('secPane_' + t);
            const btn = document.getElementById('secTabBtn_' + t);
            if (pane) pane.classList.toggle('hidden', t !== tabName);
            if (btn) {
                if (t === tabName) {
                    btn.className = 'sec-subtab-btn px-4 py-2 rounded-xl text-xs font-extrabold bg-[#0B3D2E] text-white shadow-sm transition flex items-center gap-1.5';
                } else {
                    btn.className = 'sec-subtab-btn px-4 py-2 rounded-xl text-xs font-bold bg-gray-100 text-gray-600 hover:bg-gray-200 dark:bg-gray-700 dark:text-gray-300 transition flex items-center gap-1.5';
                }
            }
        });
    }

    async function selecionarSecretariaConfig(secId) {
        if (!secId) return;
        activeSecId = Number(secId);

        // Atualiza destaque nos botões de secretaria
        document.querySelectorAll('.sec-selector-pill').forEach((b) => {
            const isSel = Number(b.dataset.secId) === activeSecId;
            b.className = isSel
                ? 'sec-selector-pill px-3.5 py-2 rounded-xl text-xs font-extrabold bg-[#FACC15] text-[#0B3D2E] shadow-sm transition whitespace-nowrap'
                : 'sec-selector-pill px-3.5 py-2 rounded-xl text-xs font-bold bg-white/10 text-emerald-100 hover:bg-white/20 transition whitespace-nowrap';
        });
        const selEl = document.getElementById('selectSecretariaConfig');
        if (selEl && Number(selEl.value) !== activeSecId) selEl.value = String(activeSecId);

        // Atualiza hidden inputs de secretaria_id nos formulários de criar função e local
        const inpFnSec = document.getElementById('cfgFuncaoSecId');
        if (inpFnSec) inpFnSec.value = String(activeSecId);
        const inpLocSec = document.getElementById('cfgLocalSecId');
        if (inpLocSec) inpLocSec.value = String(activeSecId);

        // Atualiza actions dos formulários de gestor e modelo de contrato
        const fGestor = document.getElementById('formGestorSecretaria');
        if (fGestor) fGestor.action = `/admin/secretaria/${activeSecId}/gestor/salvar`;
        const fModelo = document.getElementById('formModeloContrato');
        if (fModelo) fModelo.action = `/admin/secretaria/${activeSecId}/modelo-contrato/salvar`;
        const fRest = document.getElementById('formRestaurarModelo');
        if (fRest) fRest.action = `/admin/secretaria/${activeSecId}/modelo-contrato/restaurar`;
        const lnkPrev = document.getElementById('btnPreviaModeloContrato');
        if (lnkPrev) lnkPrev.href = `/admin/secretaria/${activeSecId}/modelo-contrato/previa`;

        const loader = document.getElementById('cfgSecLoading');
        if (loader) loader.classList.remove('hidden');

        try {
            const resp = await fetch(`/api/secretaria/${activeSecId}/estrutura`, { cache: 'no-store' });
            const data = await resp.json();
            if (!resp.ok || !data.success) {
                alert(data.message || 'Erro ao carregar dados da secretaria.');
                return;
            }
            currentData = data;
            renderizarEstruturaSecretaria(data);
        } catch (err) {
            console.error(err);
        } finally {
            if (loader) loader.classList.add('hidden');
        }
    }

    function renderizarEstruturaSecretaria(data) {
        const lblNome = document.getElementById('cfgSecTituloAtiva');
        if (lblNome) {
            lblNome.textContent = data.secretaria.nome + (data.secretaria.sigla ? ` (${data.secretaria.sigla})` : '');
        }
        const cntFn = document.getElementById('badgeQtdFuncoesSec');
        if (cntFn) cntFn.textContent = String((data.funcoes || []).length);
        const cntLoc = document.getElementById('badgeQtdLocaisSec');
        if (cntLoc) cntLoc.textContent = String((data.locais || []).length);

        renderizarGestor(data.gestor, data.historico_gestores || [], data.secretaria);
        renderizarFuncoes(data.funcoes || []);
        const ehEduc = Boolean(data.secretaria && data.secretaria.eh_educacao);
        const boxAnosNovo = document.getElementById('boxAnosOfertadosNovoLocal');
        if (boxAnosNovo) boxAnosNovo.classList.toggle('hidden', !ehEduc);
        const selTipoNovo = document.getElementById('cfgLocalTipoUnidade');
        if (selTipoNovo && ehEduc) selTipoNovo.value = 'ESCOLA';
        renderizarLocais(data.locais || [], ehEduc);
        renderizarModeloContrato(data.modelo_contrato, data.modelo_personalizado);
    }

    // ==================== ABA 1: GESTOR / SECRETÁRIO ====================
    function renderizarGestor(g, historico, sec) {
        if (!g) return;
        const setVal = (id, v) => {
            const el = document.getElementById(id);
            if (el) el.value = v == null ? '' : v;
        };
        setVal('g_tratamento', g.tratamento || 'Sr.(a)');
        setVal('g_nome_completo', g.nome_completo || '');
        setVal('g_cpf', g.cpf || '');
        setVal('g_rg', g.rg || '');
        setVal('g_orgao_emissor_rg', g.orgao_emissor_rg || '');
        setVal('g_nacionalidade', g.nacionalidade || 'brasileiro(a)');
        setVal('g_estado_civil', g.estado_civil || '');
        setVal('g_profissao_formacao', g.profissao_formacao || '');
        setVal('g_endereco', g.endereco || '');
        setVal('g_telefone', g.telefone || '');
        setVal('g_email', g.email || '');
        setVal('g_cargo_oficial', g.cargo_oficial || `Secretário(a) — ${sec.nome}`);
        setVal('g_tipo_ato_nomeacao', g.tipo_ato_nomeacao || 'DECRETO');
        setVal('g_numero_ato_nomeacao', g.numero_ato_nomeacao || '');
        setVal('g_data_nomeacao', g.data_nomeacao || '');
        setVal('g_data_posse', g.data_posse || '');
        setVal('g_diario_oficial_ref', g.diario_oficial_ref || '');
        setVal('g_carimbo_linha1', g.carimbo_linha1 || '');
        setVal('g_carimbo_linha2', g.carimbo_linha2 || '');

        const chkRel = document.getElementById('g_usar_em_relatorios');
        if (chkRel) chkRel.checked = g.usar_em_relatorios !== false;
        const chkCtr = document.getElementById('g_usar_em_contratos');
        if (chkCtr) chkCtr.checked = g.usar_em_contratos !== false;
        const chkRemAss = document.getElementById('g_remover_assinatura');
        if (chkRemAss) chkRemAss.checked = false;
        const chkSub = document.getElementById('g_substituir_gestor');
        if (chkSub) {
            chkSub.checked = false;
            const boxSub = document.getElementById('boxSubstituirGestorCampos');
            if (boxSub) boxSub.classList.add('hidden');
        }

        // Prévia da assinatura digitalizada e carimbo
        const imgAss = document.getElementById('previewAssinaturaGestor');
        const msgSemAss = document.getElementById('msgSemAssinaturaGestor');
        if (imgAss && msgSemAss) {
            if (g.assinatura_b64) {
                imgAss.src = g.assinatura_b64;
                imgAss.classList.remove('hidden');
                msgSemAss.classList.add('hidden');
            } else {
                imgAss.src = '';
                imgAss.classList.add('hidden');
                msgSemAss.classList.remove('hidden');
            }
        }
        const prevNome = document.getElementById('previewCarimboNome');
        const prevL1 = document.getElementById('previewCarimboL1');
        const prevL2 = document.getElementById('previewCarimboL2');
        if (prevNome) prevNome.textContent = (g.nome_completo ? `${g.tratamento || ''} ${g.nome_completo}`.trim() : 'Nome do(a) Secretário(a)');
        if (prevL1) prevL1.textContent = g.carimbo_linha1 || g.cargo_oficial || sec.nome;
        if (prevL2) prevL2.textContent = g.carimbo_linha2 || g.ato_resumo || 'Decreto / Portaria de Nomeação';

        // Link do PDF/Ato de nomeação anexado
        const boxAto = document.getElementById('boxAtoAnexadoAtual');
        if (boxAto) {
            if (g.id && g.tem_anexo_ato) {
                boxAto.innerHTML = `<a href="/admin/gestor/${g.id}/ato" target="_blank" class="inline-flex items-center gap-1.5 text-xs font-bold text-emerald-700 hover:underline"><i class="ph-bold ph-file-pdf"></i> Visualizar ato anexado (${escHtml(g.anexo_ato_nome || 'Ato de Nomeação')})</a>`;
                boxAto.classList.remove('hidden');
            } else {
                boxAto.innerHTML = '';
                boxAto.classList.add('hidden');
            }
        }

        // Histórico de gestores anteriores
        const histWrap = document.getElementById('boxHistoricoGestores');
        const histBody = document.getElementById('tbodyHistoricoGestores');
        if (histWrap && histBody) {
            if (historico.length) {
                histWrap.classList.remove('hidden');
                histBody.innerHTML = historico.map((h) => `
                    <tr class="border-t border-gray-100 dark:border-gray-700">
                        <td class="px-3 py-2 font-bold text-gray-800 dark:text-gray-200">${escHtml(h.nome_completo)}</td>
                        <td class="px-3 py-2 text-gray-600 dark:text-gray-300">${escHtml(h.cargo_oficial)}</td>
                        <td class="px-3 py-2 text-gray-500">${escHtml(h.ato_resumo || '—')}</td>
                        <td class="px-3 py-2 text-gray-500">${escHtml(h.data_nomeacao)} → ${escHtml(h.data_exoneracao)}</td>
                        <td class="px-3 py-2 text-right">${h.tem_anexo_ato ? `<a href="/admin/gestor/${h.id}/ato" target="_blank" class="text-emerald-700 font-bold hover:underline">PDF</a>` : '—'}</td>
                    </tr>
                `).join('');
            } else {
                histWrap.classList.add('hidden');
                histBody.innerHTML = '';
            }
        }
    }

    // ==================== ABA 2: FUNÇÕES DA SECRETARIA ====================
    function renderizarFuncoes(lista) {
        const ul = document.getElementById('listaFuncoesSecretaria');
        if (!ul) return;
        if (!lista.length) {
            ul.innerHTML = '<li class="text-xs text-gray-400 text-center py-6">Nenhuma função cadastrada para esta secretaria ainda.</li>';
            return;
        }
        ul.innerHTML = lista.map((f) => {
            const badgeComp = f.compartilhada
                ? '<span class="ml-2 text-[9.5px] font-bold uppercase px-2 py-0.5 rounded-full bg-indigo-50 text-indigo-700">Compartilhada</span>'
                : '';
            let acoes = '';
            if (f.protegida) {
                acoes = '<span class="text-[10px] font-bold text-amber-600 bg-amber-50 px-2 py-0.5 rounded-full"><i class="ph ph-lock"></i> Protegida</span>';
            } else {
                acoes += `<button type="button" onclick="abrirModalEditarFuncao(${f.id}, ${JSON.stringify(f.nome)}, ${JSON.stringify(f.secretaria_id || '')}, ${f.compartilhada ? 'true' : 'false'})" class="text-blue-600 hover:text-blue-800 p-1.5 rounded-lg bg-blue-50 dark:bg-blue-900/30" title="Editar"><i class="ph ph-pencil-simple text-sm"></i></button>`;
                if (CAN_DELETE) {
                    acoes += `<button type="button" onclick="confirmAction('/admin/delete_funcao/${f.id}', 'Excluir Função', 'Tem certeza? Verifique se não há servidores com esta função.')" class="text-red-500 hover:text-red-700 p-1.5 rounded-lg bg-red-50 dark:bg-red-900/30" title="Excluir"><i class="ph ph-trash text-sm"></i></button>`;
                }
            }
            return `
                <li class="cfg-funcao-item flex justify-between items-center text-sm p-2.5 rounded-xl bg-gray-50/70 hover:bg-gray-100/80 dark:bg-gray-700/50 transition" data-nome="${escHtml(f.nome.toLowerCase())}">
                    <div class="min-w-0 pr-2">
                        <span class="font-bold text-gray-800 dark:text-gray-100">${escHtml(f.nome)}</span>${badgeComp}
                    </div>
                    <div class="flex items-center gap-1.5 shrink-0">${acoes}</div>
                </li>
            `;
        }).join('');
    }

    function filtrarFuncoesSecretaria(termo) {
        const q = (termo || '').trim().toLowerCase();
        document.querySelectorAll('.cfg-funcao-item').forEach((li) => {
            li.classList.toggle('hidden', q && !(li.dataset.nome || '').includes(q));
        });
    }

    // ==================== ABA 3: LOCAIS DA SECRETARIA ====================
    function renderizarLocais(lista, ehEducacao) {
        const ul = document.getElementById('listaLocaisSecretaria');
        if (!ul) return;
        if (!lista.length) {
            ul.innerHTML = '<li class="text-xs text-gray-400 text-center py-6">Nenhum local de trabalho cadastrado para esta secretaria ainda.</li>';
            return;
        }
        ul.innerHTML = lista.map((l) => {
            const gps = l.latitude ? ` • <span class="text-blue-600 font-bold">GPS (${l.raio_permitido || 50}m)</span>` : '';
            const anosBadge = (l.anos_ofertados_resumo)
                ? `<span class="inline-flex items-center gap-1 ml-1.5 px-2 py-0.5 rounded-full text-[9.5px] font-extrabold bg-emerald-100 text-[#0B3D2E] dark:bg-emerald-900/40 dark:text-emerald-300"><i class="ph-bold ph-graduation-cap"></i> ${escHtml(l.anos_ofertados_resumo)}</span>`
                : (ehEducacao ? `<span class="inline-flex items-center ml-1.5 px-2 py-0.5 rounded-full text-[9.5px] font-semibold bg-amber-50 text-amber-700 border border-amber-200">Anos não definidos</span>` : '');
            const anosJson = JSON.stringify(l.anos_ofertados || []);
            let acoes = `<button type="button" onclick='abrirModalEditarLocal(${l.id}, ${JSON.stringify(l.nome)}, ${JSON.stringify(l.latitude || "")}, ${JSON.stringify(l.longitude || "")}, ${l.raio_permitido || 50}, ${JSON.stringify(l.secretaria_id || "")}, ${JSON.stringify(l.tipo_unidade || "UNIDADE")}, ${anosJson}, ${ehEducacao ? "true" : "false"})' class="text-blue-600 hover:text-blue-800 p-1.5 bg-blue-50 rounded-lg dark:bg-blue-900/30" title="Editar"><i class="ph ph-pencil-simple text-sm"></i></button>`;
            if (CAN_DELETE) {
                acoes += `<button type="button" onclick="confirmAction('/admin/delete_local/${l.id}', 'Excluir Local', 'Tem certeza? Verifique se não há servidores neste local.')" class="text-red-500 hover:text-red-700 p-1.5 bg-red-50 rounded-lg dark:bg-red-900/30" title="Excluir"><i class="ph ph-trash text-sm"></i></button>`;
            }
            return `
                <li class="cfg-local-item flex justify-between items-center text-sm p-2.5 rounded-xl bg-gray-50/70 hover:bg-gray-100/80 dark:bg-gray-700/50 transition" data-nome="${escHtml(l.nome.toLowerCase())}">
                    <div class="min-w-0 pr-2">
                        <span class="font-bold text-gray-800 dark:text-gray-100 block truncate">${escHtml(l.nome)}</span>
                        <div class="flex flex-wrap items-center gap-1 mt-0.5">
                            <span class="text-[10px] text-gray-400 uppercase">${escHtml(l.tipo_unidade || 'UNIDADE')}${gps}</span>${anosBadge}
                        </div>
                    </div>
                    <div class="flex items-center gap-1.5 shrink-0">${acoes}</div>
                </li>
            `;
        }).join('');
    }

    function filtrarLocaisSecretaria(termo) {
        const q = (termo || '').trim().toLowerCase();
        document.querySelectorAll('.cfg-local-item').forEach((li) => {
            li.classList.toggle('hidden', q && !(li.dataset.nome || '').includes(q));
        });
    }

    // ==================== ABA 4: EDITOR DE MODELO DE CONTRATO ====================
    function renderizarModeloContrato(m, personalizado) {
        if (!m) return;
        const badge = document.getElementById('badgeStatusModelo');
        if (badge) {
            badge.textContent = personalizado ? 'Modelo Personalizado Ativo' : 'Usando Modelo Padrão da Pasta';
            badge.className = personalizado
                ? 'px-2.5 py-1 rounded-full text-[10px] font-extrabold bg-emerald-100 text-emerald-800'
                : 'px-2.5 py-1 rounded-full text-[10px] font-bold bg-amber-100 text-amber-800';
        }
        const setVal = (id, v) => {
            const el = document.getElementById(id);
            if (el) el.value = v == null ? '' : v;
        };
        setVal('mc_titulo', m.titulo || '');
        setVal('mc_cidade', m.local_assinatura_cidade || '');
        setVal('mc_ementa', m.ementa || '');
        setVal('mc_preambulo', m.preambulo || '');
        setVal('mc_extrato', m.extrato_texto || '');

        const prevTimbre = document.getElementById('previewTimbreModelo');
        const msgTimbre = document.getElementById('msgTimbrePadrao');
        if (prevTimbre && msgTimbre) {
            if (m.timbre_b64) {
                prevTimbre.src = m.timbre_b64;
                prevTimbre.classList.remove('hidden');
                msgTimbre.classList.add('hidden');
            } else {
                prevTimbre.src = '';
                prevTimbre.classList.add('hidden');
                msgTimbre.classList.remove('hidden');
            }
        }
        const chkRemT = document.getElementById('mc_remover_timbre');
        if (chkRemT) chkRemT.checked = false;

        clausulasState = Array.isArray(m.clausulas) ? m.clausulas.map((c) => ({ titulo: c.titulo || '', corpo: c.corpo || '' })) : [];
        renderizarListaClausulas();
    }

    function renderizarListaClausulas() {
        const wrap = document.getElementById('mc_clausulas_list');
        if (!wrap) return;
        wrap.innerHTML = clausulasState.map((c, idx) => `
            <div class="p-3.5 rounded-xl bg-gray-50 dark:bg-gray-700/60 border border-gray-200 dark:border-gray-600 space-y-2">
                <div class="flex items-center justify-between gap-2">
                    <input type="text" value="${escHtml(c.titulo)}"
                           oninput="ConfigSecretaria.atualizarClausula(${idx}, 'titulo', this.value)"
                           onfocus="ConfigSecretaria.marcarCampoFocado(this)"
                           placeholder="Ex.: ${idx + 1} – DO OBJETO"
                           ${CAN_EDIT_MODELO ? '' : 'readonly'}
                           class="flex-1 bg-white dark:bg-gray-800 border border-gray-200 dark:border-gray-600 rounded-lg px-3 py-1.5 text-xs font-extrabold text-gray-800 dark:text-white outline-none focus:border-emerald-600">
                    ${CAN_EDIT_MODELO ? `
                    <button type="button" onclick="ConfigSecretaria.removerClausula(${idx})"
                            class="px-2 py-1.5 rounded-lg bg-rose-50 hover:bg-rose-100 text-rose-600 text-xs font-bold" title="Remover cláusula">
                        <i class="ph ph-trash"></i>
                    </button>` : ''}
                </div>
                <textarea rows="3"
                          oninput="ConfigSecretaria.atualizarClausula(${idx}, 'corpo', this.value)"
                          onfocus="ConfigSecretaria.marcarCampoFocado(this)"
                          ${CAN_EDIT_MODELO ? '' : 'readonly'}
                          class="w-full bg-white dark:bg-gray-800 border border-gray-200 dark:border-gray-600 rounded-lg px-3 py-2 text-xs text-gray-700 dark:text-gray-200 leading-relaxed outline-none focus:border-emerald-600">${escHtml(c.corpo)}</textarea>
            </div>
        `).join('');
        sincronizarClausulasHidden();
    }

    function sincronizarClausulasHidden() {
        const h = document.getElementById('mc_clausulas_json');
        if (h) h.value = JSON.stringify(clausulasState);
    }

    function atualizarClausula(idx, campo, valor) {
        if (clausulasState[idx]) {
            clausulasState[idx][campo] = valor;
            sincronizarClausulasHidden();
        }
    }

    function adicionarClausula() {
        const n = clausulasState.length + 1;
        clausulasState.push({
            titulo: `${n} – NOVA CLÁUSULA`,
            corpo: `CLÁUSULA ${n}ª – Descreva aqui as condições específicas desta secretaria...`,
        });
        renderizarListaClausulas();
    }

    function removerClausula(idx) {
        if (clausulasState.length <= 1) {
            alert('O contrato precisa manter pelo menos uma cláusula.');
            return;
        }
        clausulasState.splice(idx, 1);
        renderizarListaClausulas();
    }

    function marcarCampoFocado(el) {
        lastFocusedField = el;
    }

    function inserirVariavelNoEditor(chave) {
        const token = `{{${chave}}}`;
        const el = lastFocusedField || document.getElementById('mc_preambulo');
        if (!el || el.readOnly) return;
        const start = el.selectionStart || 0;
        const end = el.selectionEnd || 0;
        const val = el.value || '';
        el.value = val.slice(0, start) + token + val.slice(end);
        el.focus();
        el.selectionStart = el.selectionEnd = start + token.length;
        el.dispatchEvent(new Event('input', { bubbles: true }));
    }

    window.ConfigSecretaria = {
        trocarSubAbaSecretaria,
        selecionarSecretariaConfig,
        filtrarFuncoesSecretaria,
        filtrarLocaisSecretaria,
        atualizarClausula,
        adicionarClausula,
        removerClausula,
        marcarCampoFocado,
        inserirVariavelNoEditor,
        sincronizarClausulasHidden,
    };

    window.addEventListener('DOMContentLoaded', () => {
        if (window.CFG_SEC_INICIAL) {
            selecionarSecretariaConfig(window.CFG_SEC_INICIAL);
        }
    });
})(window);
