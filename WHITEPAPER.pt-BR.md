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

### 6.4 Obrigação de top-up do HP entre os rolls — verificada por simulação

Um roll não apenas redefine o preço — ele redefine o capital do HP. Depois de cada perna, cada lado precisa travar `M / P1` BTC no novo vault. Se o pagamento do HP for menor que o novo travamento, o HP precisa completar a diferença com fundos próprios; se for maior, ele retira o lucro. O top-up é, portanto, **ilimitado em uma tendência de baixa sustentada**: cada perna de -30% custa ao HP 60% fixos do nocional da perna, e o HP precisa continuar injetando capital novo para manter o vault vivo.

Tendência de baixa sustentada, três pernas de -30% (BTC US$ 90.000 → 63.000 → 44.100 → 30.870, -65,7% no total), vault de US$ 10.000:

| Perna | Preço do BTC | Pagamento ao HP | Top-up do HP | HP injetado até aqui |
|---|---|---|---|---|
| 1 | US$ 63.000 (-30%) | US$ 4.000 | US$ 6.000 | US$ 16.000 |
| 2 | US$ 44.100 (-30%) | US$ 4.000 | US$ 6.000 | US$ 22.000 |
| 3 | US$ 30.870 (-30%) | US$ 4.000 | US$ 6.000 | US$ 28.000 |

O usuário permanece em US$ 10.000 nas três pernas. O HP injetou US$ 28.000 no total, detém US$ 10.000 no vault, e seu P&L líquido é **-US$ 18.000 (-180% do seu capital inicial de US$ 10.000, -64,3% do total injetado)**. Um long 2x simples de US$ 90.000 a US$ 30.870 teria sido liquidado a -50%; a estrutura de roll mantém o HP vivo, mas só enquanto ele continuar financiando os top-ups.

O P&L da cadeia é a **soma dos retornos 2x por perna sobre um nocional fixo de US$ 10.000, e não 2x a variação total**. Queda e depois alta — US$ 90.000 → 63.000 → 81.900 (BTC -9,0% no total) — deixa o HP no zero a zero (P&L líquido US$ 0): ele injeta US$ 6.000 na perna de queda e retira US$ 6.000 na perna de alta. Um long 2x contínuo estaria em -18% no mesmo caminho. O roll redefine a base de alavancagem a cada perna, e é isso que torna a perda do HP por perna um valor fixo de US$ 6.000 em qualquer direção.

Consequência, já na especificação de interfaces ([DLC_ORACLE_SPEC.md](DLC_ORACLE_SPEC.md) §6.2): **um roll falha de forma segura (fail closed) se o HP não puder fazer o top-up**. O vault é liquidado, não é reaberto, e o SATD do usuário fica resgatável imediatamente. A emissão de novos vaults pausa até que um hedge provider com capital suficiente apresente colateral. Isso é um limite de liveness do mint, e não um risco de solvência para os detentores atuais — o usuário continua sendo pago integralmente na liquidação.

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

### Tabela de gap crash — verificada por simulação

Um gap crash salta abaixo do piso do DLC antes que um roll possa ser executado, então o déficit é real: o total de BTC do vault vale menos do que o SATD emitido contra ele. Por vault de US$ 10.000 emitido a US$ 90.000:

| Preço do BTC P1 | Variação | Total do vault | Déficit | Déficit, % da oferta |
|---|---|---|---|---|
| US$ 45.000 | -50,0% | US$ 10.000 | US$ 0 | 0,00% |
| US$ 42.750 | -52,5% | US$ 9.500 | US$ 500 | 5,00% |
| US$ 40.000 | -55,6% | US$ 8.889 | US$ 1.111 | 11,11% |
| US$ 30.000 | -66,7% | US$ 6.667 | US$ 3.333 | 33,33% |

O fundo de 5% cobre exatamente um gap crash até **US$ 42.750 (-52,5%)** a partir de uma entrada a US$ 90.000. Gaps mais profundos geram haircut aos detentores: em uma oferta de US$ 10.000.000, um gap até US$ 40.000 deixa um haircut de 6,11% depois que o fundo paga, e um gap até US$ 30.000 deixa um haircut de 28,33%. A fração do déficit é `1 - 2 * (P1 / P0)`, então ela cresce duas vezes mais rápido do que a queda do preço abaixo do piso — o fundo é um amortecedor para gaps moderados, não uma garantia contra um gap extremo. É por isso que o roll antecipado a ±30% e o TWAP de 1 hora importam: o vault nunca deve ficar parado no piso esperando um gap.

### 8.1 Velocidade de formação e de recomposição do fundo — verificada por simulação

O fundo começa em zero. Sua receita é 20% da taxa de estabilidade (padrão de 3% ao ano) mais 50% das taxas de mint e de redeem (0,10% cada) sobre o giro. Isso é dinheiro lento: em uma oferta de US$ 10.000.000, o fundo cresce **0,60% da oferta por ano sem giro, 0,70% com a oferta inteira girando uma vez por ano, 1,10% com giro anual de 5x e 1,80% com giro mensal completo (12x)**.

| Giro anual (oferta emitida E resgatada) | Receita do fundo | Anos para atingir a meta de 5% a partir do zero |
|---|---|---|
| 0x (sem giro) | 0,60% da oferta / ano (US$ 60.000) | 8,33 |
| 1x | 0,70% / ano (US$ 70.000) | 7,14 |
| 5x | 1,10% / ano (US$ 110.000) | 4,55 |
| 12x (giro mensal completo) | 1,80% / ano (US$ 180.000) | 2,78 |

Um saque também é lento para recompor. Depois de um saque de US$ 200.000 (fundo de US$ 500.000 → US$ 300.000 em uma oferta de US$ 10.000.000), recompor os US$ 200.000 leva **3,33 anos sem giro, 2,86 com 1x, 1,82 com 5x e 1,11 com 12x**.

Consequência para o design: **o fundo precisa ser constituído (seeded) até a sua meta de 5% antes que o teto de oferta suba acima de US$ 100.000** (ver §12, Fase 3). Lançar com o teto de US$ 100.000 e o fundo vazio deixaria os primeiros detentores sem amortecedor contra gap crash por anos. A constituição pode vir da alocação de lançamento (por exemplo, os hedge providers fundadores apresentam os primeiros 5% como parte do seu colateral) ou de manter o teto em US$ 100.000 até que a receita de taxas forme o fundo — o mecanismo é uma decisão da Fase 3, mas o requisito já está no design: nenhuma elevação de teto sem o fundo completo.

Execute `python3 simulate.py` para reproduzir esta tabela, ou `python3 -m unittest discover -s tests -v` para a suíte completa de testes (`tests/test_simulate.py`, 21 testes).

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
| Constituição do fundo de seguro | 5% da oferta antes de o teto subir acima de US$ 100 mil | Só a receita de taxas leva 2,8–8,3 anos para formar o fundo (ver §8.1) |
| Janela de forced exit | 7 dias | Fuga de censura da L2 para a L1 |
| Tetos de oferta (em fases) | US$ 100 mil → US$ 1 mi → US$ 10 mi | Ver roadmap; tetos estão em código imutável por fase |

## 10. Riscos

| Risco | Probabilidade | Mitigação |
|---|---|---|
| Conluio de 5-de-7 oráculos | Baixa, mas é o principal risco residual | Oráculos independentes, chaves/fontes públicas, 6-de-7 sob estresse, pausa de disputa |
| Flash crash >50% em <1h, antes do roll | Baixa | Roll antecipado a ±30%, TWAP de 1h, fundo de seguro de 5%, haircut pro-rata como último recurso |
| Liquidez de HP seca (ninguém quer long 2x em bear market) | Média | Taxa de estabilidade sobe para 8% ao ano automaticamente; mint pausa, redeem continua aberto |
| HP não consegue fazer top-up em um roll em tendência de baixa sustentada | Média | Roll falha de forma segura: vault é liquidado, usuário resgatável imediatamente; mint pausa até que um HP capitalizado apresente colateral (§6.4). Cada perna de -30% custa ao HP US$ 6.000 por vault de US$ 10.000, sem limite |
| Fundo de seguro começa vazio no lançamento | Média | Fundo constituído até a meta de 5% antes de o teto subir acima de US$ 100.000 (§8.1); só a receita de taxas precisa de 2,8–8,3 anos |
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
- **Fase 1 — Protótipo DLC na Signet:** DLC com oráculo único, roll manual, 1 vault, sem valor real. Provar a matemática de pagamento na testnet do Bitcoin. As interfaces estão definidas em [DLC_ORACLE_SPEC.md](DLC_ORACLE_SPEC.md) (em inglês; termos do vault, CETs, formato de atestação do oráculo, motor do rollup, subconjunto da Fase 1 na §10).
- **Fase 2 — Oráculo com limiar + testnet do rollup:** oráculo FROST 5-de-7, auto-roll, mint/redeem na testnet de um ZK rollup. Testnet pública, bug bounty.
- **Fase 3 — Auditoria + mainnet guardada:** 2 auditorias independentes + verificação formal da fórmula de pagamento. Teto de oferta de US$ 100.000 em código imutável. BTC real, usuários reais, limitado. O fundo de seguro é constituído até a sua meta de 5% antes de o teto subir acima de US$ 100.000 (§8.1).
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
