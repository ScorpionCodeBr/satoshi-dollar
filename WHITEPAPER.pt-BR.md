# Satoshi Dollar (SATD) — Um Dólar Trust-Minimized Lastreado em Bitcoin

**Nome:** Satoshi Dollar
**Token:** SATD — 1 SATD = US$ 1,00
**Token do provedor de hedge:** BULL2 — uma posição comprada 2x em BTC
**Status:** Design v0.1 — não implantado, nenhum código auditado, nenhum lançamento em mainnet
**Idioma:** português. Versão em inglês: [WHITEPAPER.md](WHITEPAPER.md).

## Resumo

SATD é uma stablecoin em dólar lastreada 1:1 em valor por bitcoin, sem banco, sem custodiante, sem BTC embrulhado (wrapped), sem corretora centralizada e sem token de governança com poderes de administrador.

Ela combina três peças que já existem separadamente:

1. **DLC (Discreet Log Contract) na L1 do Bitcoin** — o BTC nunca sai do Bitcoin. Ele fica travado em um endereço Taproot 2-de-2 (usuário + provedor de hedge). Somente uma assinatura do oráculo pode liberar a divisão correta.
2. **Um hedge via DLC, e não um perpétuo em corretora centralizada** — a contraparte do hedge também trava BTC. Se o BTC cair, ela paga ao emissor. Se o BTC subir, o emissor paga a ela. Os dois lados são totalmente colateralizados.
3. **Emissão em um ZK rollup ancorado no Bitcoin, com contratos imutáveis** — mint/redeem, arbitragem de peg e liquidação são código permissionless. Sem chave de administrador, sem proxy de upgrade, sem pausa controlada por uma empresa. Um usuário censurado pode fazer forced exit para a L1 com uma prova BitVM2.

A confiança residual é explícita e mínima: um conjunto de oráculos com limiar 5-de-7 e a correção do código DLC / ZK / BitVM. Não existe um único custodiante, federação de ponte ou corretora que possa roubar ou congelar o colateral.

Trustless 100% no sentido matemático não existe para um peg em dólar, porque o preço do dólar é um dado externo. SATD é trust-minimized (confiança minimizada): ele só quebra se a maioria dos oráculos independentes conspirar sobre o mesmo preço, ou se houver um bug crítico em código auditado.

---

## 1. O problema

Os dólares existentes lastreados em BTC mantêm todos um ponto de confiança:

| Modelo | Exemplo | Ponto de confiança |
|---|---|---|
| Sobrecolateralizado em uma sidechain | DOC (Money on Chain), DLLR (Sovryn) na Rootstock | Federação da ponte PowPeg (9 pegnatories) + oráculo |
| Delta-neutro, hedge em corretora centralizada | USDe (Ethena), USDh (Hermetica) | Corretora + custodiante + emissor; o mint de USDh exige KYC |
| Puramente algorítmico, sem colateral | UST (Terra) | Apenas confiança — colapsou em espiral da morte |

SATD remove a ponte, o custodiante e a corretora centralizada. O BTC fica na L1, o hedge é peer-to-peer em um DLC, e a emissão é código imutável em um rollup.

## 2. Princípios de design

1. **O BTC nunca sai da L1.** Sem wBTC, tBTC, rBTC ou qualquer token embrulhado no caminho principal.
2. **Nenhuma parte sozinha pode mover o colateral.** Todo pagamento precisa da atestação do oráculo.
3. **Os dois lados do hedge são totalmente colateralizados.** Sem crédito, sem contraparte subcolateralizada.
4. **Sem governança.** Os parâmetros são fixos na implantação. Nenhum voto de token pode mudar as regras de colateral, emitir um bailout ou congelar resgates.
5. **O resgate está sempre aberto.** O mint pode pausar se não houver liquidez de hedge. O redeem nunca pausa, exceto por um curto circuit breaker automático após um movimento extremo do oráculo.
6. **A falha é transparente e pro-rata.** Se o fundo de seguro se esgotar em um gap crash, os detentores dividem o haircut proporcionalmente. Sem bailout escondido, sem promessa de lastro total além da matemática deste documento.

## 3. Arquitetura — três camadas

```
Carteira do usuário (BTC L1)
   |
   | trava BTC no vault DLC (Taproot 2-de-2)
   v
Vault DLC — L1 do Bitcoin
  - Usuário trava C BTC, provedor de hedge trava C BTC
  - Conjunto de oráculos assina o preço P1 no vencimento / roll
  - A divisão do pagamento é determinística a partir de P0, P1, C
   |
   | Prova ZK do travamento (ponte ancorada em BitVM2, só prova, sem custódia)
   v
ZK Rollup (equivalente a EVM, ex. no estilo Alpen Strata / Citrea)
  - Motor de mint / redeem / rollover de SATD (imutável)
  - Contabilidade de BULL2 para os provedores de hedge
  - Contabilidade do fundo de seguro
   |
   v
Token SATD (no rollup, transferível só queimando no rollup
e provando isso na L1 — o rollup nunca detém BTC do usuário)
```

### 3.1 Por que um rollup, e por que ele não reintroduz custódia

O rollup não detém **nenhum BTC**. Ele só detém contabilidade: quem emitiu quanto SATD contra qual vault DLC. O BTC está na L1, no DLC.

Se o sequenciador do rollup censurar um usuário, o usuário envia uma transação de forced exit na L1 com uma prova BitVM2 / ZK de propriedade do seu DLC. A janela de saída é de 7 dias. É o mesmo modelo de confiança de um ZK rollup no Ethereum, ancorado na segurança do Bitcoin.

Se o código do rollup tiver um bug, o DLC na L1 ainda não pode ser roubado só pelo operador do rollup — um pagamento ainda precisa da assinatura do oráculo e das condições do script DLC.

## 4. O vault DLC — a primitiva central

### 4.1 Configuração

Um usuário quer emitir `M` SATD (em USD).

- Preço de entrada `P0` = BTC/USD no mint, a partir do TWAP do oráculo.
- O usuário trava `C = M / P0` BTC.
- Um provedor de hedge (HP) trava o mesmo `C` BTC.
- Total travado `T = 2C` BTC, valendo `2M` USD na entrada.
- Vencimento / ciclo de roll: 7 dias. Roll antecipado se o preço se mover 30% em relação a `P0` (ver §6).

O HP não é um custodiante. O BTC dele fica travado no mesmo endereço Taproot 2-de-2. Ele não pode sacar antes, e o usuário também não.

### 4.2 Pagamento na liquidação

Ao preço `P1`, o usuário deve terminar com exatamente `M` USD em BTC, e o HP fica com o restante:

```
BTC do usuário  = M / P1
BTC do HP       = T - M / P1 = 2C - M / P1
USD do usuário  = M  (por construção, para qualquer P1 dentro do intervalo)
USD do HP       = T * P1 - M
```

O payoff do HP é uma **posição comprada 2x em BTC**:

```
Retorno do HP = (P1 / P0 - 1) * 2
```

Confira: +10% no BTC → HP +20%. -10% no BTC → HP -20%. +100% no BTC → HP +200%. -50% no BTC → HP -100% (zero).

Esse é o incentivo: o HP é um especulador comprado com alavancagem. Ele fornece o hedge porque quer exposição 2x em BTC, mais uma taxa de estabilidade (ver §7). É o mesmo papel do BPro na Money on Chain, explicitado como um token: **BULL2**.

### 4.3 Exemplo trabalhado — verificado por simulação

Emitir **US$ 10.000 em SATD a P0 = US$ 90.000**.

O usuário trava 0,111111 BTC, o HP trava 0,111111 BTC. Total 0,222222 BTC = US$ 20.000.

| Preço do BTC P1 | Variação | Usuário recebe | HP recebe | Retorno do HP |
|---|---|---|---|---|
| US$ 81.000 | -10% | 0,123457 BTC = US$ 10.000 | 0,098765 BTC = US$ 8.000 | -20,0% |
| US$ 99.000 | +10% | 0,101010 BTC = US$ 10.000 | 0,121212 BTC = US$ 12.000 | +20,0% |
| US$ 45.000 | -50% | 0,222222 BTC = US$ 10.000 | 0,000000 BTC = US$ 0 | -100,0% |
| US$ 180.000 | +100% | 0,055556 BTC = US$ 10.000 | 0,166667 BTC = US$ 30.000 | +200,0% |
| US$ 117.000 | +30% | 0,085470 BTC = US$ 10.000 | 0,136752 BTC = US$ 16.000 | +60,0% |

O usuário fica sempre com US$ 10.000 dentro do intervalo. O HP absorve toda a volatilidade, com alavancagem 2x.

Simulação: `simulate.py` nesta pasta reproduz todas as linhas acima.

### 4.4 Intervalo e por que o roll é necessário

O payoff do DLC só é definido dentro de `[0,5 * P0, 2,0 * P0]`. Fora desse intervalo, a fórmula daria ao HP um valor negativo, o que é impossível.

Exemplo: a US$ 30.000 (-66,7%), o total travado vale só US$ 6.667, mesmo que o HP fique com zero. O usuário ficaria com US$ 3.333 a menos.

É por isso que existe o roll antecipado a ±30% e um fundo de seguro (§6, §8). O vault nunca espera até a borda. Ele faz o roll bem antes de chegar ao piso ou ao teto, resetando `P0` para o preço atual.

## 5. Oráculo — o último ponto de confiança, minimizado

### 5.1 Limiar, e não um único oráculo

- **7 oráculos independentes**, operados por organizações diferentes, em infraestruturas e jurisdições diferentes.
- **Assinatura Schnorr com limiar 5-de-7 (FROST).** Um único oráculo não pode assinar um preço sozinho. Cinco precisam assinar o mesmo preço para produzir uma assinatura agregada que o DLC aceita.
- **Fonte de preço:** mediana do BTC/USD à vista em Binance, Coinbase, Kraken e Bitstamp. Cada oráculo calcula isso de forma independente. Qualquer fonte a mais de 1% da mediana é descartada naquela rodada.
- **TWAP:** média ponderada por tempo de 1 hora para preços de liquidação e de roll. Um pico de preço de 1 minuto não pode disparar um roll nem uma liquidação.
- **Cadência:** preço de liquidação a cada 7 dias, em horário UTC fixo; preço de verificação de roll a cada 1 hora para o gatilho de ±30%.

### 5.2 Disputa e circuit breaker

- Se o BTC se mover mais de 20% em 1 hora, o mint pausa automaticamente por 1 hora e a liquidação passa a exigir 6-de-7 assinaturas em vez de 5-de-7.
- Se menos de 5 oráculos assinarem em até 24 horas após o vencimento, um fallback 4-de-7 é permitido só após um timelock de 48 horas, e só para liquidar (nunca para emitir novos vaults).
- As identidades, chaves e fontes de preço dos oráculos são públicas. Qualquer pessoa pode verificar uma assinatura em relação ao preço publicado.

Risco residual, dito claramente: se 5 dos 7 oráculos conspirarem sobre um preço falso, eles podem roubar a diferença até o limite do intervalo do DLC. Essa é a premissa de confiança. Ela é estritamente mais fraca do que confiar em um custodiante, em uma federação de ponte ou em uma corretora, mas não é zero.

## 6. Rollover

### 6.1 Roll normal — a cada 7 dias

No vencimento, o DLC antigo é liquidado a `P1`. O usuário fica com `M / P1` BTC. O HP fica com o restante. Um novo DLC é aberto imediatamente a `P0_novo = P1`, com cada lado travando `M / P1` BTC. O usuário não precisa enviar uma nova transação se autorizar o auto-roll no mint; o roll é executado pelo contrato do rollup usando os fundos liquidados.

### 6.2 Roll antecipado — a ±30%

Se o TWAP horário se mover 30% em relação a `P0` em qualquer direção, o vault faz o roll antecipado, usando a mesma matemática de liquidação.

Rollover trabalhado, continuando o exemplo de US$ 10.000:

- Dia 0: mint a US$ 90.000. Cada lado trava 0,111111 BTC.
- Dia 5: BTC a US$ 117.000 (+30%). Gatilho. O usuário fica com 0,085470 BTC (US$ 10.000). O HP fica com 0,136752 BTC (US$ 16.000).
- Novo DLC a US$ 117.000: cada lado trava 0,085470 BTC. O HP saca seu lucro: 0,051282 BTC (US$ 6.000).
- Dia 7: BTC cai para US$ 81.000 (-30,8% em relação a US$ 117.000). Gatilho de novo. Total travado 0,170940 BTC = US$ 13.846. O usuário fica com 0,123457 BTC (US$ 10.000). O HP fica com 0,047483 BTC (US$ 3.846), um retorno de -61,5% na nova perna, que é 2x o movimento de -30,8%.

O usuário permanece em US$ 10.000 nos dois rolls (menos as taxas). A alavancagem 2x do HP se compõe por perna, exatamente como uma posição alavancada deve se comportar.

### 6.3 Mercado lateral — sem decay para o usuário

BTC US$ 90.000 → 99.000 → 81.000 → 90.000 ao longo de 30 dias, sem nunca disparar um roll (todos os movimentos <30% em relação à entrada):

| Preço | Valor do usuário | Valor do HP |
|---|---|---|
| US$ 90.000 | US$ 10.000 | US$ 10.000 |
| US$ 99.000 | US$ 10.000 | US$ 12.000 |
| US$ 81.000 | US$ 10.000 | US$ 8.000 |
| US$ 90.000 | US$ 10.000 | US$ 10.000 |

Diferente de um token inverso com rebalanceamento diário (ver BTCDOWN), o usuário da stablecoin não tem volatility decay. O HP termina no zero a zero se o BTC terminar no zero a zero, mais a taxa de estabilidade que ele ganhou.

## 7. Mint, redeem, peg e taxas

### 7.1 Mint

1. O usuário envia BTC para um novo vault DLC e escolhe um HP no pool aberto de liquidez (ou o protocolo casa com o HP mais barato).
2. O ZK rollup verifica a prova de travamento na L1.
3. O rollup emite `M` SATD para o usuário, menos a taxa de mint.

### 7.2 Redeem

1. O usuário queima `M` SATD no rollup.
2. O vault é fechado ao TWAP atual do oráculo `P`.
3. O usuário recebe `M / P` BTC na L1, menos a taxa de redeem. O HP recebe o restante.
4. O resgate é sempre em BTC, nunca em USD fiduciário. SATD é um direito sobre BTC no valor de US$ 1, e não um direito sobre um dólar de banco.

### 7.3 Arbitragem de peg (sem módulo de estabilidade de peg)

- Se SATD negociar a US$ 0,99 em uma DEX, qualquer pessoa pode comprar barato e resgatar por US$ 1,00 em BTC. Lucro de US$ 0,01 por SATD.
- Se SATD negociar a US$ 1,01, qualquer pessoa pode emitir novo SATD por US$ 1,00 em BTC e vender por US$ 1,01.
- Essa arbitragem é permissionless e não depende do emissor. É o mesmo mecanismo que mantém DAI e LUSD da Liquity perto do peg, sem um pool de estabilidade centralizado.

### 7.4 Taxas — custo trabalhado para US$ 10.000 em 30 dias

| Taxa | Alíquota | Sobre US$ 10.000 / 30 dias |
|---|---|---|
| Taxa de mint | 0,10% | US$ 10,00 |
| Taxa de estabilidade para o HP | 3,00% ao ano | US$ 24,66 |
| Taxa de redeem | 0,10% | US$ 10,00 |
| **Total** | | **US$ 44,66** |

A taxa de estabilidade é o pagamento base do HP por fornecer o hedge mesmo quando o BTC fica parado. Ela é algorítmica: se a liquidez de HP for escassa, ela sobe (até 8% ao ano); se a liquidez de HP for abundante, ela cai (piso de 1% ao ano). Ela é paga em SATD a partir das taxas de mint e de uma pequena parte do ganho do HP no roll, e não impressa do nada.

## 8. Fundo de seguro

- **Meta:** 5% da oferta de SATD, detida em BTC em um vault DLC separado, com o mesmo conjunto de oráculos.
- **Financiado por:** 50% das taxas de mint/redeem + 20% da taxa de estabilidade, até atingir a meta.
- **Usado somente quando:** um movimento de gap ultrapassa o gatilho de roll antes que um roll possa ser executado — por exemplo, um flash crash de mais de 50% dentro de uma hora, com o TWAP do oráculo ainda em liquidação — e o total de BTC do vault vale menos do que o SATD emitido contra ele.
- **Se o fundo se esgotar:** o déficit restante é dividido pro-rata pelos detentores de SATD no resgate (um haircut transparente). Não há promessa de bailout. Isso está nos termos do token, e não escondido.

Exemplo: oferta de US$ 10.000.000, fundo de US$ 500.000. Um gap crash deixa um déficit de US$ 200.000. O fundo paga. SATD permanece a US$ 1,00. Se o déficit fosse de US$ 700.000, o fundo pagaria US$ 500.000 e os US$ 200.000 restantes seriam um haircut de 2% no resgate até que novas taxas reconstruíssem o fundo.

## 9. Parâmetros (v0.1)

| Parâmetro | Valor | Por quê |
|---|---|---|
| Colateral por lado | 100% do valor emitido | Total travado de 200%, usuário eficiente em capital a 1:1 |
| Intervalo do DLC | [0,5x, 2,0x] P0 | HP zera a -50%, usuário permanece inteiro; teto a +100% |
| Ciclo de roll | 7 dias | Curto o bastante para limitar o drift do oráculo, longo o bastante para limitar as taxas |
| Gatilho de roll antecipado | ±30% em relação a P0 | Bem dentro do intervalo, deixa 20 pontos de margem até o piso |
| Limiar do oráculo | 5-de-7 FROST, 6-de-7 sob estresse | Nenhum oráculo sozinho pode mentir; sob estresse é preciso supermaioria |
| TWAP do oráculo | 1 hora | Elimina manipulação por pico isolado |
| Taxa de mint / redeem | 0,10% cada | Paga o fundo de seguro + HP |
| Taxa de estabilidade | 1–8% ao ano, padrão 3% | Algorítmica conforme a liquidez de HP |
| Meta do seguro | 5% da oferta | Cobre um gap crash de até ~5% da oferta |
| Janela de forced exit | 7 dias | Fuga de censura da L2 para a L1 |
| Tetos de oferta (em fases) | US$ 100 mil → US$ 1 mi → US$ 10 mi | Ver roadmap; tetos estão em código imutável por fase |

## 10. Riscos

| Risco | Probabilidade | Mitigação |
|---|---|---|
| Conluio de 5-de-7 oráculos | Baixa, mas é o principal risco residual | Oráculos independentes, chaves/fontes públicas, 6-de-7 sob estresse, pausa de disputa |
| Flash crash >50% em <1h, antes do roll | Baixa | Roll antecipado a ±30%, TWAP de 1h, fundo de seguro de 5%, haircut pro-rata como último recurso |
| Liquidez de HP seca (ninguém quer long 2x em bear market) | Média | Taxa de estabilidade sobe para 8% ao ano automaticamente; mint pausa, redeem continua aberto |
| Bug de implementação em DLC / Taproot | Média | Biblioteca DLC em Rust, 2 auditorias independentes, verificação formal da matemática de pagamento, bug bounty, tetos em fases |
| Bug no ZK rollup / BitVM2 ou censura do sequenciador | Média | Forced exit para a L1 em 7 dias; o rollup não detém BTC; o DLC ainda precisa da assinatura do oráculo |
| SATD perde o peg em mercados secundários se o redeem for lento | Baixa | Redeem on-chain e permissionless; arbitragem em §7.3; taxa de redeem de só 0,10% |
| Regulatório | Incerta | Sem fiduciário, sem banco, sem emissor detendo fundos de usuários; mint/redeem é uma interação com smart contract. Revisão jurídica necessária por jurisdição antes de qualquer lançamento público. Este documento não é aconselhamento jurídico. |

## 11. Comparação

| | SATD (este design) | DOC / DLLR | USDe | BTD (Alpen, anunciado) |
|---|---|---|---|---|
| O BTC sai da L1? | Não | Sim, para a Rootstock via PowPeg | Sim, para corretora/custodiante | Não (ZK rollup) |
| Custodiante? | Não | Federação da ponte | Sim, custodiantes + corretora | Não |
| Local do hedge | DLC peer-to-peer | Sobrecolateralização, sem hedge | Perp em corretora | Sobrecolateralização |
| Eficiência de capital | 1:1 para o usuário (200% no total) | 150–200% para o usuário | 1:1 | ~110–150% para o usuário |
| Governança / admin | Nenhuma, imutável | Token de DAO | Empresa | Nenhuma, imutável |
| Confiança no oráculo | Limiar 5-de-7 | Oráculo + federação | Empresa + corretora | Oráculo + ponte ZK |
| Em produção? | Não — só design | Sim, TVL pequeno | Sim, grande | Não — testnet |

## 12. Roadmap (proposto)

- **Fase 0 — Spec + simulação (agora):** este whitepaper + `simulate.py`. Sem fundos, sem testnet.
- **Fase 1 — Protótipo DLC na Signet:** DLC com oráculo único, roll manual, 1 vault, sem valor real. Provar a matemática de pagamento na testnet do Bitcoin.
- **Fase 2 — Oráculo com limiar + testnet do rollup:** oráculo FROST 5-de-7, auto-roll, mint/redeem na testnet de um ZK rollup. Testnet pública, bug bounty.
- **Fase 3 — Auditoria + mainnet guardada:** 2 auditorias independentes + verificação formal da fórmula de pagamento. Teto de oferta de US$ 100.000 em código imutável. BTC real, usuários reais, limitado.
- **Fase 4 — Escalar só com evidência:** 6 meses sem saque do fundo de seguro e sem depeg >1% por >1 hora → teto de US$ 1.000.000. Mais 6 meses limpos → teto de US$ 10.000.000. Qualquer saque do seguro pausa a escala até um post-mortem público.
- **Fase 5 — Sem nova escala sem uma segunda auditoria** após qualquer mudança material no conjunto de oráculos, no rollup ou na biblioteca DLC.

## 13. Decisões em aberto (para the project lead)

1. **Nome / ticker:** SATD é o nome de trabalho. Alternativas: DLUSD, Satoshi Dollar.
2. **Escolha do rollup:** Alpen Strata vs Citrea vs um rollup BitVM2 próprio. Alpen está mais próximo do design do BTD; Citrea está há mais tempo em testnet. Essa escolha decide a prova da ponte, e não a matemática do DLC.
3. **Token do HP:** o BULL2 deve ser um token negociável (como um ETF comprado 2x) ou só contabilidade interna? Negociável traz mais liquidez de HP, mas também um segundo token para manter.
4. **Construir ou publicar primeiro como proposta?** O padrão do BTCDOWN foi: whitepaper + código em público, convidando contribuidores. O mesmo padrão serve aqui, mas com tetos em fases e auditorias antes de qualquer BTC real.

---

## Apêndice — fórmulas

```
C  = M / P0            travamento do usuário e do HP (BTC)
T  = 2C                total travado (BTC)
Usuário(P1) = M / P1   BTC para o usuário na liquidação
HP(P1)      = T - M / P1  BTC para o HP na liquidação
Retorno do HP = 2 * (P1 / P0 - 1)
Gatilho de roll: |P / P0 - 1| >= 0,30
Intervalo: 0,5 * P0 <= P1 <= 2,0 * P0
Taxa de estabilidade (30d): M * 0,03 * 30 / 365
```

## Aviso legal

Este é um documento de design, e não uma oferta de investimento nem aconselhamento financeiro ou jurídico. SATD não existe como token implantado. Nenhum fundo deve ser enviado para qualquer endereço que afirme ser SATD. O design não foi auditado. Os números são simulações com base nas premissas declaradas, e não garantias.
