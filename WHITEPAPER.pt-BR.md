# Satoshi Dollar (SATD) — Um Dólar Trust-Minimized Lastreado em Bitcoin

**Nome:** Satoshi Dollar
**Token:** SATD — meta de 1 SATD = US$ 1,00, só dentro dos limites declarados neste documento; não é garantia
**Token do provedor de hedge:** BULL2 — uma posição comprada 2x em BTC
**Status:** Design + protótipos, remediação de auditoria implementada com lacunas nomeadas (17/12/2026) — não implantado, nenhum código auditado externamente, nenhum token, nenhum lançamento em mainnet. "v1.0" nomeou os documentos e protótipos concluídos contra o escopo que declaravam; nunca significou stablecoin implantável, e as auditorias de 17/12/2026 mostraram que o design de dólar fungível ainda não fechava. Ver [AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md) (em inglês).
**Resultado da remediação (17/12/2026).** Onde o corpo abaixo e este parágrafo discordarem, este parágrafo e [AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md) (em inglês) são mais novos. O vault 2-de-2 foi substituído, para qualquer token que terceiros detenham, pelo vault guardado ([prototype/remediation/GUARDED_VAULT.md](prototype/remediation/GUARDED_VAULT.md), em inglês): chave NUMS não gastável, usuário + provedor de hedge + pelo menos 5 de 7 chaves de guardas, 603 resultados pré-assinados com adaptador incluindo as duas caudas, escrow do detentor, refunds com timelocks decrescentes — provado em regtest do Bitcoin Core, com os proventos do escrow como custódia de limiar declarada. O oráculo ganha consenso de preço na Rodada 0, preço de entrada autenticado, fim do nível 4-de-7, fontes fail-closed, janela de estresse de 900 segundos incluindo o vencimento e atualidade de estresse de 180 segundos (defasagem no crash de referência: 6,508% no modelo do keeper, 6,98% no modelo do `simulate.py`; ambos rotulados no registro). O circuito de taxas é um buffer de estabilidade em BTC pré-financiado, rolls gratuitos e divisão 50/30/20 das taxas de mint/redeem; a perda é pro-rata, o BULL2 é de ciclo único e qualquer detentor pode enfileirar um resgate forçado com relógio em blocos, em emulação. Rolls medidos: 632 vB v1 sequencial, 339 vB guardado (um piso até as saídas do buffer serem fiadas). **Ainda não é um sistema fiado só**: buffer/escrow do HP nas CETs em Rust, transporte v3, cobertura de subconjuntos, construtor de financiamento v2, protocolo de ponte, backtest histórico e custódia do fundo estão abertos, listados exatamente no registro. Nada está implantado, auditado externamente ou é trustless.
**Idioma:** português. Versão em inglês: [WHITEPAPER.md](WHITEPAPER.md).

## Resumo

SATD é um design de stablecoin em dólar lastreada 1:1 em valor por bitcoin dentro de limites declarados, buscando nenhum banco, nenhum custodiante, nenhum BTC embrulhado (wrapped), nenhuma corretora centralizada e nenhum token de governança com poderes de administrador. Várias dessas metas ainda não são propriedades: a custódia das chaves do fundo de seguro e o direito executável de um detentor de BULL2 negociável estão sem solução, e este resumo diz isso em vez de pegar emprestada a linguagem do sistema acabado.

Ela combina três peças que já existem separadamente:

1. **DLC (Discreet Log Contract) na L1 do Bitcoin** — o BTC nunca sai do Bitcoin. Ele fica travado em um endereço Taproot 2-de-2 (usuário + provedor de hedge). Uma CET pré-assinada precisa de uma atestação do oráculo para liberar a divisão correta; como especificado originalmente, porém, as duas partes juntas também poderiam gastar cooperativamente pelo caminho da chave Taproot — o buraco de conluio encontrado em 17/12/2026. Uma chave interna não gastável (só caminhos de script) é um fechamento factível no Bitcoin hoje; o registro de remediação diz o que foi de fato implementado e provado.
2. **Um hedge via DLC, e não um perpétuo em corretora centralizada** — a contraparte do hedge também trava BTC. Se o BTC cair, ela paga ao emissor. Se o BTC subir, o emissor paga a ela. Os dois lados são totalmente colateralizados.
3. **Emissão em um ZK rollup ancorado no Bitcoin, com contratos imutáveis** — mint/redeem, arbitragem de peg e liquidação são desenhados como código permissionless, sem chave de administrador, sem proxy de upgrade e sem pausa controlada por uma empresa — propriedades especificadas de um sistema não implantado, não demonstradas. Forced exit sob censura é requisito, não recurso demonstrado: a emulação cobre só o usuário original do vault, depois de uma janela de 7 dias em relógio atestado, sem liberar BTC na L1 por si só. Uma fila acessível a qualquer detentor e ancorada em blocos da L1 é o caminho factível nomeado, ainda por demonstrar.

A confiança residual é explícita e mínima: um conjunto de oráculos com limiar 5-de-7 e a correção do código DLC / ZK / BitVM. Não há federação de ponte nem corretora única no caminho do vault; se alguém pode roubar ou congelar valor depende das peças não resolvidas nomeadas abaixo (conluio pelo caminho da chave, chaves do fundo, direito do detentor), não desta frase.

Trustless 100% no sentido matemático não existe para um peg em dólar, porque o preço do dólar é um dado externo. SATD é trust-minimized por intenção, e a lista honesta de formas de quebrar é maior que conluio e bugs — a maioria não precisa de atacante nenhum: conluio de oráculos; falha ou não convergência dos oráculos (como sete concordam em bytes idênticos, quantos assinantes designados podem estar offline); as duas partes do DLC gastando o colateral cooperativamente pelo caminho da chave após o mint; um token fungível cujo detentor não tem direito executável sobre uma CET de endereço fixo, e liquidação que não extingue o token; defasagem do TWAP em movimento rápido; movimentos de gap fora do intervalo do DLC, onde a grade original não tinha saída na L1; abandono do provedor de hedge num bear profundo; exaustão do fundo de seguro e a custódia das chaves dele, ainda não especificada; congestionamento de taxas contra transações pré-assinadas; censura do sequenciador sem saída demonstrada para o detentor; bugs em código não auditado (nada aqui é auditado externamente, então "código auditado" não nomeia nada que exista); e, num horizonte de décadas, um computador quântico criptograficamente relevante (§10.1). O registro de remediação de 17/12/2026 ([AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md)) classifica cada um como provado, factível e implementado em simulação/regtest, conjectura plausível ou impossível hoje. Nada neste documento é promessa de que 1 SATD valerá US$ 1,00 fora dos limites que a própria matemática declara.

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
2. **Nenhuma parte sozinha pode mover o colateral.** Todo pagamento *pré-assinado* precisa da atestação do oráculo; as duas partes juntas são a exceção que o texto original perdeu (caminho cooperativo da chave), e remover esse caminho é item de remediação, não premissa.
3. **Os dois lados do hedge são totalmente colateralizados.** Sem crédito, sem contraparte subcolateralizada.
4. **Sem governança — como objetivo, com uma contradição nomeada.** Os parâmetros devem ser fixos na implantação, sem voto de token capaz de mudar regras de colateral, emitir bailout ou congelar resgates. Mas tetos que sobem após auditorias e histórico limpo, pausas até um post-mortem e rotação de oráculos são juízos humanos; ou as condições de avanço viram código autônomo verificável on-chain (factível, não implementado), ou um poder de segurança limitado e com timelock é declarado. Declarar imutabilidade simples e progressão julgada ao mesmo tempo é falso, e este documento não faz mais isso.
5. **O resgate nunca é pausado pelo circuit breaker.** O disjuntor pausa só o *mint*, por 1 hora, enquanto liquidações e resgates continuam abertos sob o limiar elevado (§5.2; spec §5.4; o código do keeper e do motor implementa exatamente isso). O mint também pode pausar se não houver liquidez de hedge. Uma redação anterior aqui e no invariante I5 da spec dizia o oposto; estava errada e está corrigida. Limite honesto: "nunca pausado" é regra do protocolo, não garantia de liveness — falha de oráculo, congestionamento de taxas ou censura do sequenciador ainda podem atrasar uma saída na prática.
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

No vault v0.1 os dois lados fora do intervalo não são simétricos: abaixo do piso uma atestação `default` autoriza o saque do fundo de seguro e o haircut pro-rata restante (§8; spec §7), enquanto acima do teto não existe CET de liquidação nem caminho de default — uma atestação ali é inválida (spec I3), restando só o refund conjunto com timelock em maturidade + 7 dias, que devolve a cada lado a própria trava e não honra a divisão em dólares. O guarded vault de 2026-12-17 fecha as caudas com seus próprios resultados pré-assinados, caudas incluídas (ver [AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md) e [prototype/remediation/GUARDED_VAULT.md](prototype/remediation/GUARDED_VAULT.md)); ele ainda não está ligado em um sistema único. De qualquer forma, `simulate.py` não pode extrapolar a fórmula v0.1: `settle()` e o preço atestado em `settle_at_attested()` levantam erro fora de `[0,5 * P0, 2,0 * P0]` (bordas inclusivas), em vez de pagar ao HP BTC negativo abaixo do piso ou uma CET nunca assinada acima do teto.

É por isso que existe o roll antecipado a ±30% e um fundo de seguro (§6, §8). Num movimento lento, o vault faz o roll bem antes de chegar ao piso ou ao teto, resetando `P0` para o preço atual. Num crash rápido e sustentado isso não vale: a verificação horária do roll lê o TWAP de 1 hora, que atrasa em relação ao preço spot a ponto de o piso ser atingido antes que o gatilho do TWAP possa disparar — quantificado em §6.2 (atraso do gatilho de roll). O roll ainda dispara na próxima verificação horária, liquidado pelo TWAP; o usuário é pago pelo TWAP enquanto o BTC vale o preço spot mais baixo, então a perda é defasagem (§5.3), e não um shortfall do fundo.

## 5. Oráculo — o último ponto de confiança, minimizado

### 5.1 Limiar, e não um único oráculo

- **7 oráculos independentes**, operados por organizações diferentes, em infraestruturas e jurisdições diferentes.
- **Assinatura Schnorr com limiar 5-de-7 (FROST).** Um único oráculo não pode assinar um preço sozinho. Cinco precisam assinar o mesmo preço para produzir uma assinatura agregada que o DLC aceita.
- **Fonte de preço:** mediana do BTC/USD à vista em quatro grandes corretoras spot (fontes A–D; endpoints públicos exatos no código do protótipo do oráculo). Cada oráculo calcula isso de forma independente. Qualquer fonte a mais de 1% da mediana é descartada naquela rodada.
- **TWAP:** média ponderada por tempo de 1 hora para preços de liquidação e de roll. Um pico de preço de 1 minuto não pode disparar um roll nem uma liquidação.
- **Cadência:** preço de liquidação a cada 7 dias, em horário UTC fixo; preço de verificação de roll a cada 1 hora para o gatilho de ±30%.

### 5.2 Disputa e circuit breaker

- Se o BTC se mover mais de 20% em 1 hora, o mint pausa automaticamente por 1 hora e a liquidação passa a exigir 6-de-7 assinaturas em vez de 5-de-7.
- Se menos de 5 oráculos assinarem em até 24 horas após o vencimento, um fallback 4-de-7 é permitido só após um timelock de 48 horas, e só para liquidar (nunca para emitir novos vaults).
- As identidades, chaves e fontes de preço dos oráculos são públicas. Qualquer pessoa pode verificar uma assinatura em relação ao preço publicado.

Risco residual, dito claramente: se 5 dos 7 oráculos conspirarem sobre um preço falso, eles podem roubar a diferença até o limite do intervalo do DLC. Essa é a premissa de confiança. Ela é estritamente mais fraca do que confiar em um custodiante, em uma federação de ponte ou em uma corretora, mas não é zero.

### 5.3 Atraso do TWAP e atestação desatualizada (quantificado)

O TWAP de 1 hora elimina a manipulação por pico isolado, mas ele atrasa em relação a um movimento rápido e genuíno — e o atraso é uma perda real, não um erro de arredondamento. O CET paga pelo TWAP atestado, enquanto o BTC que o usuário recebe vale o preço verdadeiro no momento da liquidação. Para um movimento linear dentro da janela, o TWAP é o ponto médio, então uma queda de fração `m` custa ao usuário `m / (2 - m)` da paridade:

| Movimento em 1 hora | TWAP | Usuário recebe | Perda vs paridade |
|---|---|---|---|
| -5% | US$ 87.750 | US$ 9.743,59 | 2,56% |
| -10% | US$ 85.500 | US$ 9.473,68 | 5,26% |
| -20% | US$ 81.000 | US$ 8.888,89 | 11,11% |
| -30% | US$ 76.500 | US$ 8.235,29 | 17,65% |
| +30% | US$ 103.500 | US$ 11.304,35 | -13,04% (ganho; o HP paga) |

Um atraso depois da janela piora o quadro, porque o pagamento do CET fica fixo no preço atestado enquanto o preço verdadeiro continua se movendo. Depois de uma hora de crash de -30% (TWAP atestado de US$ 76.500):

| Preço verdadeiro na liquidação | Usuário recebe | Perda vs paridade |
|---|---|---|
| US$ 63.000 (sem movimento adicional) | US$ 8.235,29 | 17,65% |
| US$ 59.850 (10 min a mais na mesma taxa) | US$ 7.823,53 | 21,76% |
| US$ 56.700 (-10% a mais) | US$ 7.411,76 | 25,88% |
| US$ 44.100 (-30% a mais) | US$ 5.764,71 | 42,35% |
| US$ 31.500 (-50% a mais) | US$ 4.117,65 | 58,82% |

Duas consequências, ditas claramente:

1. **Mesmo o limite de atualidade da própria especificação custa dinheiro.** Uma atestação pode ser assinada até 10 minutos depois do fim da sua janela de TWAP (spec §5.3). Em um crash de -30%/h, essa defasagem máxima permitida soma 4,12 pontos à perda do usuário (17,65% → 21,76%).
2. **O fundo de seguro não cobre defasagem.** O fundo só paga quando o total do vault, medido ao preço de liquidação (atestado), vale menos do que o SATD emitido (§8). Com um preço atestado de US$ 76.500, o total do vault vale US$ 17.000 contra US$ 10.000 emitidos, então o gatilho do fundo nunca dispara — a perda de US$ 4.235,29 do usuário a um preço verdadeiro de US$ 44.100 é uma perda por defasagem, não por gap. O pior caso é o caminho de fallback de §5.2: sem atestação 5-de-7 em 24 horas e depois um timelock de 48 horas, a liquidação pode ficar travada por 72 horas enquanto o preço continua se movendo; uma queda adicional de -30% nesse período custa ao usuário 42,35%.

### 5.4 Mitigações da defasagem — quantificadas; (a) decidida em 15/12/2026

Os três candidatos da spec §11.6, modelados na mesma hora de crash de -30% (US$ 90.000 → US$ 63.000, linear). Linha de base (TWAP de 1 hora, liquidação imediata): o usuário perde 17,65%. O candidato (a) foi decidido em 15/12/2026 (DECISIONS.md §3) para atestações de liquidação e de verificação de roll da Fase 2; a Fase 1 mantém o TWAP de 1 hora. As auditorias de 17/12/2026 acrescentam que a decisão literal deixou o *vencimento* (maturity) na janela de 1 hora e que resta uma perda residual de 9,83% no atraso máximo de atualidade — ver o registro de remediação para o que mudou.

**(a) TWAP de 15 minutos quando o movimento de 1 hora passar de 20%.** O preço atestado é o TWAP dos últimos 15 minutos da hora — o ponto médio de US$ 69.750 e US$ 63.000, ou seja, US$ 66.375 na hora de -30%. O gatilho é estrito: um movimento de exatamente -20% *não* o dispara.

| Movimento em 1 hora | TWAP de 15 min | Usuário recebe | Perda vs paridade | Linha de base (TWAP de 1h) |
|---|---|---|---|---|
| -20% (não dispara) | — | US$ 8.888,89 | 11,11% | 11,11% |
| -25% | US$ 70.312,50 | US$ 9.600,00 | 4,00% | 14,29% |
| -30% | US$ 66.375,00 | US$ 9.491,53 | 5,08% | 17,65% |
| -40% | US$ 58.500,00 | US$ 9.230,77 | 7,69% | 25,00% |

Com o atraso máximo de atualidade de 10 minutos da spec (preço verdadeiro US$ 59.850), (a) custa ao usuário 9,83% em vez dos 21,76% da linha de base. O trade-off é honesto: um TWAP de 15 minutos é mais fácil de manipular do que um de 1 hora — uma janela mais curta precisa de menos capital para ser movida — então a regra só encurta a janela em horas de estresse, quando o movimento já passou de 20%.

**(b) Preço spot do fim da janela quando |spot − TWAP| / TWAP > 10%.** Para um movimento linear de fração `m`, a diferença spot–TWAP é `m / (2 − m)`, então o gatilho dispara para um movimento de 1 hora além de 18,18%. Num movimento genuíno, liquidar pelo spot remove o atraso por completo: a hora de -30% liquida a US$ 63.000 e o usuário fica com exatamente US$ 10.000. Com o atraso de 10 minutos, o usuário perde só 5,00% — apenas o movimento do próprio atraso, nada mais. O preço disso: (b) converte o risco de atraso do TWAP em risco de distorção do spot. Se o spot atestado for empurrado para fora do preço verdadeiro por uma fração `δ`, o usuário fica com `1 / (1 + δ)` da paridade — uma distorção de +5% custa 4,76%, de +10% custa 9,09%, e um spot empurrado *para baixo* 5% paga ao usuário 5,26% às custas do HP. Um atacante precisaria distorcer o spot em mais de +21,43% no fim da janela para que (b) fosse pior do que o TWAP de 1 hora numa hora de crash de -30%. Mas note a assimetria: o gatilho só dispara durante um movimento grande, que é exatamente quando distorcer o spot é mais lucrativo — (b) precisa ser combinado com uma fonte de spot que o atacante não consiga mover barato, ou os 21,43% de margem são o número errado em que confiar.

**(c) Recusar uma atestação desatualizada e pedir uma nova janela.** O custo é o atraso, e o atraso não compra o que parece comprar. Se o crash continuar a -30%/h na segunda hora, o TWAP novo é US$ 53.550 e o usuário perde 17,65% — a *mesma* perda, uma hora depois. Se o preço ficar parado em US$ 63.000, o usuário é ressarcido integralmente (US$ 10.000); se ele se recuperar totalmente para US$ 90.000, o usuário ganha 17,65% (US$ 11.764,71), o espelho do atraso. Com mais 10 minutos de atraso num crash que continua, (c) custa 21,76%, idêntico à linha de base. Em resumo, (c) é uma aposta na reversão à média, não uma correção para um movimento sustentado: só ajuda quando o movimento foi um pico.

| Regra, hora de crash de -30%, liquidação imediata | Usuário recebe | Perda vs paridade |
|---|---|---|
| Linha de base: TWAP de 1 hora | US$ 8.235,29 | 17,65% |
| (a) TWAP de 15 minutos | US$ 9.491,53 | 5,08% |
| (b) Spot do fim da janela | US$ 10.000,00 | 0,00% |
| (c) Nova atestação, crash continua | US$ 8.235,29 | 17,65% |
| (c) Nova atestação, preço parado | US$ 10.000,00 | 0,00% |
| (c) Nova atestação, recuperação total | US$ 11.764,71 | -17,65% (ganho) |

Com o atraso máximo de atualidade de 10 minutos, a mesma ordem se mantém: linha de base 21,76%, (a) 9,83%, (b) 5,00%, (c) crash que continua 21,76%. A ordem é o insumo da decisão da Fase 2, não a decisão: (a) é a melhoria conservadora, (b) é a mais forte se a fonte do spot for confiável sob estresse, (c) só vale a pena se o design estiver disposto a apostar que movimentos rápidos revertem.

Todos os números foram verificados por `simulate.py` (`twap_window`, `short_twap_user_frac`, `short_twap_applies`, `spot_trigger_move`, `spot_distortion_user_frac`, `reattest_user_frac`, `settle_at_attested`) e cobertos por 13 testes em `tests/test_simulate.py` (além dos 9 testes de defasagem de §5.3).


### 5.5 Quantização das CETs — um segundo arredondamento, bem menor

Além da defasagem do TWAP, a liquidação arredonda o preço atestado para a CET mais próxima — os preços são quantizados em passos de 0,5% de `P0` (spec §4.2), 301 CETs por vault. Os passos são frações absolutas de `P0`, então o erro relativo cresce quando o preço cai: a pior perda é `(passo / 2) / (P_q / P0)` — 0,50% no passo do piso, 0,25% no peg, 0,125% no teto. A v0.1 da spec afirmava primeiro um "no máximo 0,25%" fixo; isso só vale no peg e está corrigido na spec §4.2. O erro absoluto médio sobre um preço de liquidação uniformemente distribuído é 0,116%, e o arredondamento para o mais próximo é simétrico (média zero). Arredondar para baixo seria unilateral a favor do usuário e duas vezes maior (até 1,00% no piso, pago pelo HP), então o arredondamento para o mais próximo continua sendo a regra. O `floor()` para satoshis inteiros no pagamento perde menos de 0,000005% num mint de US$ 10.000 — desprezível.

Escala: a quantização é de segunda ordem ao lado da defasagem de 17,65% do TWAP, mas 0,50% é metade do orçamento de 1% de depeg da Fase 4. Se os depegs forem medidos na liquidação, passos de 0,25% (601 CETs, pior caso 0,25% no piso) são a forma barata de recuperar a margem — uma opção da Fase 2, não decidida aqui.

| Passo | CETs | Pior erro, piso | Pior erro, peg | Pior erro, teto | Erro médio no intervalo |
|---|---|---|---|---|---|
| 0,1% | 1.501 | 0,10% | 0,05% | 0,025% | 0,023% |
| 0,25% | 601 | 0,25% | 0,125% | 0,0625% | 0,058% |
| 0,5% (v0.1) | 301 | 0,50% | 0,25% | 0,125% | 0,116% |
| 1% | 151 | 1,00% | 0,50% | 0,25% | 0,231% |
| 2% | 76 | 2,00% | 1,00% | 0,50% | 0,462% |

Todos os números foram verificados por `simulate.py` (seção de quantização das CETs: `cet_count`, `quantized_price`, `cet_user_frac`, `cet_max_error_frac`, `cet_mean_abs_error_frac`, `cet_range_mean_abs_error_frac`, `satoshi_floor_loss_frac`) e cobertos por 11 testes em `tests/test_simulate.py` (`TestCETQuantization`).

### 5.6 Atraso do circuit breaker — o disjuntor de 20% lê um TWAP

O disjuntor de §5.2 dispara quando "o BTC se mover mais de 20% em 1 hora (TWAP)". O parêntese importa, porque um movimento de TWAP não é um movimento de spot — e a spec não define qual comparação o disjuntor lê. Duas leituras, com diferença de 2x:

- **(a) Dentro da janela:** o TWAP da hora comparado com o preço do início da janela. Para um movimento linear de fração `m`, o TWAP é o ponto médio, então ele se move `m / 2`: o disjuntor precisa de um movimento sustentado do spot além de ±40% na hora. Um crash de -30%/h move o TWAP só -15%, então o disjuntor nunca dispara durante ele — o mint não pausa e a liquidação continua 5-de-7 enquanto o usuário perde 17,65%.
- **(b) Hora contra hora:** o TWAP desta hora comparado com o TWAP da hora anterior. Num movimento linear sustentado, os dois TWAPs são pontos médios de pernas adjacentes, então TWAPs consecutivos diferem pelo movimento integral da hora `m`: o disjuntor dispara quando `|m| > 20%` — mas só na segunda verificação horária, já que a primeira hora não tem TWAP anterior para comparar (contra um TWAP pré-crash parado, ela lê -15%).

| Movimento do spot em 1 hora | Movimento do TWAP dentro da janela | Disjuntor (a) | Movimento do TWAP hora contra hora | Disjuntor (b) |
|---|---|---|---|---|
| -30% | -15% | silencioso | -30% | dispara (hora 2) |
| -40% | -20% | silencioso (> estrito) | -40% | dispara |
| -41% | -20,5% | dispara | -41% | dispara |
| +30% | +15% | silencioso | +30% | dispara (hora 2) |
| +50% | +25% | dispara | +50% | dispara |

Duas consequências, ditas claramente:

1. **Os "20%" do enunciado são a leitura hora contra hora.** Na leitura dentro da janela, o disjuntor é um dispositivo de ±40%/h, e a hora de crash de -30%/h — o caso de estresse central deste documento — nunca o aciona.
2. **O disparo não muda nada na liquidação.** Ele pausa o mint por uma hora e eleva o limiar para 6-de-7; o usuário continua liquidando pelo TWAP e continua perdendo o valor da defasagem. O disjuntor protege futuros minters, não o vault que está sendo liquidado.

A leitura foi fixada em 15/12/2026 (DECISIONS.md §3): hora contra hora (b) para o circuit breaker, enquanto o movimento dentro da hora é o gatilho separado que encurta a janela do TWAP na §5.4. Duas comparações diferentes de 20%, que nunca devem dividir um símbolo.

Todos os números foram verificados por `simulate.py` (`breaker_twap_move_within_window`, `breaker_spot_move_needed`, `breaker_fires_within_window`, `hour_over_hour_twap_move`, `breaker_fires_hour_over_hour`) e cobertos por 8 testes em `tests/test_simulate.py` (`TestCircuitBreakerLag`).

### 5.7 Robustez da mediana — o que uma fonte de preço ruim pode e não pode fazer

Cada oráculo tira a mediana das quatro fontes de spot e descarta qualquer fonte a mais de 1% dessa mediana (spec §5.2). A mediana é robusta, mas o quanto ela é robusta depende de quantas fontes estão ruins. Preço honesto de US$ 90.000:

| Fontes ruins | Empurrão | Preço atestado | Distorção | Descarte |
|---|---|---|---|---|
| 1 de 4 | +5% | US$ 90.000 | 0,00% | fonte empurrada descartada |
| 2 de 4 | +2% | US$ 90.900 | +1,00% | nada descartado (0,99% da mediana) |
| 2 de 4 | +5% | **sem preço** | — | menos de três concordam, fail closed (fallback antigo: US$ 92.250) |
| 3 de 4 | +2% | US$ 91.800 | +2,00% | fonte honesta descartada em vez disso |
| 3 de 4 | +5% | US$ 94.500 | +5,00% | fonte honesta descartada em vez disso |

Por que uma fonte ruim não consegue mover a mediana: com quatro fontes, a mediana é a média das duas do meio, e uma única fonte empurrada é um extremo, nunca uma das duas do meio — qualquer que seja o tamanho do empurrão. Com três fontes presentes, um empurrão grande deixa duas sobreviventes e a regra fail-closed recusa. Duas fontes ruins têm supremo de distorção de **1,0101% para cima / 0,9901% para baixo** — não o 1,00% redondo que uma versão anterior desta seção imprimia, que era só o exemplo de +2% da tabela (a exatamente +2%, elas ficam a 0,99% da mediana deslocada e sobrevivem). Com tolerância `t`, o teto é `t/(1-t)` para cima e `t/(1+t)` para baixo, fontes honestas iguais: a mediana pode se mover até uma fonte honesta ficar exatamente a `t` dela. Com quatro fontes presentes, o par ruim precisa ser empurrado o dobro da distorção (+2,0202% / -1,9802%); com três, o empurrão é a própria distorção. É supremo, não máximo — o limite construído exatamente é recusado pela comparação em ponto flutuante nas duas implementações — e fontes ruins desiguais nunca o superam. Além dele, a rodada recusa em vez de se mover mais: duas fontes empurradas -2% colocam a mediana em US$ 89.100, onde a mesma distância de US$ 900 é 1,01% da mediana mais baixa, então menos de três locais concordam e não há preço (o fallback antigo atestava US$ 89.100). Dispersão honesta desloca o teto e não é medida por esta tabela. Três fontes ruins são donas da mediana: a distorção é o empurrão integral, e o descarte dispara na fonte honesta em vez disso.

Mais dois casos, da mesma regra:

- **Fonte congelada num crash.** Preço verdadeiro de US$ 63.000, uma fonte congelada em US$ 90.000: atestado US$ 63.000, distorção de 0,00% — a mediana a ignora. Duas fontes congeladas: uma divisão 2-2, a mediana (US$ 76.500) fica entre os dois grupos, todas as fontes estão a 17,65% dela, e desde 17/12/2026 essa rodada **não produz preço** (o fallback antigo atestava US$ 76.500, 21,43% acima do preço verdadeiro).
- **Dispersão honesta, empurrão pequeno.** US$ 89.000 / US$ 90.000 / US$ 91.000, meio empurrado +0,56%: a regra antiga atestava +0,84% a partir de duas sobreviventes; duas sobreviventes agora é sem preço.

Conclusão: o feed de preços tolera uma minoria de fontes ruins, não uma maioria — a mesma forma da premissa de confiança 5-de-7. Uma fonte ruim é grátis; duas custam até 1,0101% para cima / 0,9901% para baixo, fontes honestas iguais (ou nenhum preço, além do limite); três custam o que elas afirmarem. O canto do conjunto vazio está definido desde 17/12/2026: fail closed, identicamente no oráculo e na simulação, com custo de vivacidade declarado (três locais presentes, um outlier: sem preço).

Todos os números foram verificados por `simulate.py` (`median_price`, `attested_median`, `source_drag_frac`) e cobertos por 12 testes em `tests/test_simulate.py` (`TestMedianRobustness`); o teto, seu limite nas duas implementações e cada linha desta tabela e da spec são re-derivados e travados por `prototype/backtest/tests/test_spec_median_table.py` (18/12/2026).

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

#### Atraso do gatilho de roll — o roll por TWAP vs o piso

O exemplo trabalhado acima se move 30% ao longo de dias, então a verificação horária do TWAP o vê a tempo. Num movimento rápido e sustentado, não. O TWAP da janela que começa no movimento é o ponto médio do movimento até ali, então ele cruza o gatilho de ±30% só quando o preço spot já se moveu ±60%: o gatilho dispara depois de `2 × 0,30 / |m|` horas de um movimento linear sustentado a `m` por hora, e o preço spot nesse momento é sempre 0,40 × `P0` num crash (1,60 × `P0` numa alta), qualquer que seja a taxa. O piso do DLC (0,50 × `P0`) é atingido depois de `0,50 / |m|` horas — sempre antes do gatilho, em qualquer taxa de crash. Um crash de -30%/h precisa de 2,00 h para o TWAP cruzar -30%, mas atinge o piso depois de 1,67 h; um crash de -80%/h precisa de 0,75 h e atinge o piso depois de 0,62 h. A alta é assimétrica: o teto (2,00 × `P0`) é atingido depois de `1,00 / m` horas, depois do gatilho, então uma alta sempre faz o roll antes do teto.

Verificações horárias do roll (preço linear dentro de cada hora, compondo entre as horas):

| Movimento | Roll dispara | TWAP no roll | Spot no roll | Usuário | HP |
|---|---|---|---|---|---|
| -30%/h | Hora 2 | US$ 53.550 (-40,5%) | US$ 44.100 (0,49×, abaixo do piso) | US$ 8.235,29 | US$ 1.564,71 (-84,4%) |
| -15%/h | Hora 3 | US$ 60.148 (-33,2%) | US$ 55.271 (0,61×) | US$ 9.189,19 | US$ 3.093,31 (-69,1%) |
| -10%/h | Hora 4 | US$ 62.330 (-30,7%) | US$ 59.049 (0,66×) | US$ 9.473,68 | US$ 3.648,32 (-63,5%) |
| +30%/h | Hora 2 | US$ 134.550 (+49,5%) | US$ 152.100 (1,69×, abaixo do teto) | US$ 11.304,35 | US$ 22.495,65 (+125,0%) |

O modo de falha é a velocidade, não o tamanho: um crash lento faz o roll a tempo, um rápido faz o roll depois do piso. Note que a fração do usuário por hora é a mesma em todas as horas para uma taxa constante — o roll atrasado aparece no saldo do HP e na distância que o spot já percorreu abaixo do piso. Esta é uma segunda razão pela qual o candidato do gatilho por spot (§5.4 (b)) importa: ele dispara quando o movimento do spot chega a 18,18%, ou seja, depois de 0,61 h de um crash de -30%/h, antes do piso a 1,67 h. Isso é evidência quantificada para a decisão da Fase 2, não a decisão em si — a regra da v0.1 continua sendo o TWAP de 1 hora.

Todos os números verificados por `simulate.py` (`roll_twap_crossing_hours`, `price_at_twap_roll_crossing`, `floor_crossing_hours`, `cap_crossing_hours`, `floor_before_twap_roll`, `roll_lag_path`) e cobertos por 11 testes em `tests/test_simulate.py`.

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

### 6.5 Custo do roll — a taxa que o desenho nunca precifica — verificado por simulação

A tabela da §7.4 precifica um mint e um redeem por 30 dias. Mas o relógio de vencimento é de 7 dias, então um detentor que fica 30 dias passa por ~4,3 rolls e um detentor que fica um ano passa por ~52 — e nem o whitepaper nem a especificação dizem se um roll cobra taxa. A especificação diz apenas que o novo vault "herda o mesmo `M`, o mesmo cronograma de taxas" (§6.2) — um cronograma, não uma cobrança. Três leituras, precificadas no mesmo vault de US$ 10.000:

| Leitura | Taxa por roll | Custo em 30 dias (base §7.4) | Custo anual de rolls | Usuário após 52 rolls (se o usuário pagar) | Custo de deter / ano |
|---|---|---|---|---|---|
| (a) Roll gratuito | 0 | US$ 44,66 | 0,00% | US$ 10.000,00 | 3,00% ao ano |
| (b) Taxa de mint no novo vault | 0,10% | US$ 87,51 | 5,21% | US$ 9.493,04 | 8,21% ao ano |
| (c) Redeem + mint | 0,20% | US$ 130,37 | 10,43% | US$ 9.011,31 | 13,43% ao ano |

A tabela da §7.4 só é verdadeira na leitura (a). Na leitura (c), o custo em 30 dias é 2,9x o da tabela, e um detentor que paga a taxa do roll perde 9,89% da paridade em um ano só com taxas de roll, antes da taxa de estabilidade de 3% — a "stablecoin" sangra um décimo do seu valor por ano. A contagem de rolls não é a saída: um Monte Carlo de retornos log diários (2.000 caminhos) encontra ~52 rolls por ano em qualquer volatilidade até 80% (média 52,00, máximo 53) e 52,84 a 120% de volatilidade — o relógio de vencimento domina, os rolls antecipados somam menos de um por ano mesmo num mercado selvagem. (Fechamentos diários subestimam levemente os cruzamentos intradiários, então esses são limites inferiores para a taxa de rolls antecipados.)

Quem paga também não está decidido, e os dois pagadores naturais delimitam o dano. Se o **usuário** paga, a taxa compõe sobre o saldo do usuário (`M * (1 - f)^N`). Se o **HP** paga, ela sai direto do retorno esperado do HP na §7.5 e desloca o limite de saída para cima: a 80% de volatilidade, a tendência abaixo da qual um HP racional abandona o vault passa de **−33,5% ao ano** (rolls gratuitos) para **−30,9%** na leitura (b) e **−28,3%** na leitura (c). De qualquer forma, o custo é real — a única pergunta é em qual balanço ele cai.

As mesmas taxas que sangram o detentor constroem o fundo de seguro, porque o fundo recebe 50% das taxas de mint/redeem. Com giro zero, o fundo cresce 0,60% da oferta por ano na leitura (a) — 17,50 anos até a meta de 10,5% — mas 3,21% ao ano na leitura (b) (3,27 anos) e 5,81% ao ano na leitura (c) (1,81 ano). O trade-off é um número só, não dois: cobrar taxas de roll financia o fundo de seguro em menos de dois anos (1,81 ano na leitura (c), não menos de um — uma frase anterior aqui carregava a aritmética da meta antiga de 5%) e cobra do detentor até 13,43% ao ano por isso; rolls gratuitos mantêm a detenção barata e deixam o fundo dependente da constituição inicial (§8.1).

Além das taxas do protocolo, rolls tocam a L1. Medido, não orçado (17/12/2026): o roll sequencial v1 realmente executado na Signet tem **632 vB** (CET de 212 vB + duas transações de funding de 210 vB; base 518 vB) — a estimativa antiga de ~370 vB do WP2 esqueceu uma transação de funding — e o roll guardado v2 em transação única tem **339 vB** em regtest, um piso até as saídas do buffer de estabilidade serem fiadas. A 20 sats/vB e US$ 90.000, são US$ 11,38 contra US$ 6,10 por roll, 5,93% contra 3,18% de um vault de US$ 10.000 por ano; os vaults econômicos mínimos com orçamento de 0,50%/ano são US$ 118.636 e US$ 63.635. ~275 vB para uma forma cooperativa v1 continua conjectura. A cadência dos rolls, e não o cronograma de taxas, é o fator de custo dominante.

Decidido em 17/12/2026: rolls do protocolo são gratuitos (leitura (a)); as leituras cobradas acima são contrafactuais mantidos porque precificam a decisão. Quem paga a taxa da L1 ainda precisa estar declarado nos termos do vault — um HP não consegue precificar o hedge até saber se é ele quem paga.

Rode `python3 simulate.py` para reproduzir esta seção, ou `python3 -m unittest discover -s tests -v` para a suíte completa de testes.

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

### 7.5 Economia do hedge provider — Monte Carlo, verificada por simulação

A taxa é o pagamento *declarado* do HP, mas o retorno real do HP é a posição 2x em si. A pergunta que o design precisa responder com honestidade é: **alguém quer esse trabalho?** A simulação roda um vault de HP por um ano de rolls semanais (52 pernas, cada uma um nocional novo de US$ 10.000 a 2x), com retornos log semanais retirados de N(μ/52, σ²/52) com σ = 80% de volatilidade anual, 20.000 caminhos, seed 20261209, em `simulate.py` (`hp_year_paths`). A alternativa do HP é deter US$ 10.000 de BTC 1x pelo ano. A taxa de estabilidade de 3% ao ano rende semanalmente sobre o nocional. Duas notas de modelagem: passos semanais ignoram o gatilho de roll de ±30% dentro da semana — um gatilho só *divide* uma perna, então os totais anuais são exatos e as estatísticas de drawdown são levemente conservadoras; e o HP é assumido como sempre completando o top-up dentro do ano, com a decisão de abandonar analisada separadamente abaixo.

| Deriva log do BTC / ano | HP média | HP mediana | HP p10 | HP p90 | Hold média | Hold mediana | Caminhos abaixo de -100% em algum momento | HP supera o hold | Top-ups brutos / ano | Capital extra de pico (média / mediana) | Taxa de equilíbrio |
|---|---|---|---|---|---|---|---|---|---|---|---|
| -50% | -32,6% | -33,6% | -234,6% | +172,8% | -16,7% | -39,3% | 55,7% | 51,4% | 478% | 133% / 115% | +18,9% ao ano |
| -20% | +27,4% | +26,3% | -175,8% | +233,9% | +12,4% | -18,1% | 43,1% | 64,7% | 449% | 103% / 83% | -12,0% ao ano |
| 0% | +67,6% | +66,5% | -136,4% | +274,9% | +37,3% | +0,0% | 34,9% | 72,7% | 430% | 86% / 66% | -27,3% ao ano |
| +20% | +107,9% | +106,8% | -96,9% | +316,0% | +67,7% | +22,2% | 27,7% | 78,1% | 412% | 72% / 52% | -37,2% ao ano |
| +50% | +168,7% | +167,6% | -37,3% | +378,0% | +126,4% | +64,9% | 18,8% | 81,6% | 386% | 55% / 36% | -39,3% ao ano |

As médias de Monte Carlo concordam com as fórmulas fechadas dentro de 0,4 ponto (média do HP sem taxa = 2 × 52 × (exp(μ_w + σ_w²/2) − 1); média do hold = exp(μ + σ²/2) − 1), então a tabela é a expectativa analítica mais a distribuição ao redor dela — e a distribuição é o ponto.

**Achado 1 — o HP é um colhedor de volatilidade, não um recebedor de rendimento.** Cada roll semanal reabre o vault com um nocional fixo de US$ 10.000: depois de uma perna de queda o HP faz top-up (compra a queda), depois de uma perna de alta ele saca (vende a alta). Esse comprar-na-baixa-vender-na-alta semanal vale cerca de σ²/2 por ano em termos log esperados, dobrado pela alavancagem 2x. Num ano parado, o HP espera **+67,6%** contra **+37,3%** de deter BTC 1x, e supera o hold em 72,7% dos caminhos — *mesmo com taxa de estabilidade zero*. A taxa de equilíbrio é negativa em todos os cenários de parado a alta (−27,3% num ano parado): a taxa não é o que faz o trabalho pagar. O trabalho paga porque a estrutura de roll colhe volatilidade.

**Achado 2 — a taxa não salva um bear market.** Num ano de deriva log de −50%, a taxa que igualaria o retorno médio do HP ao do hold é **+18,9% ao ano**, acima do teto de 8% do design. A banda de 1–8% é quase irrelevante para a decisão do HP em qualquer direção: desnecessária em anos parados ou de alta, insuficiente num bear profundo. A afirmação honesta é que a liquidez de HP é um recurso de *regime de mercado*, não algo ajustável por taxa.

**Achado 3 — o limiar de abandono.** Num roll após uma perna de −30%, o HP fica com um pagamento de US$ 4.000 ou injeta US$ 6.000 para continuar. Um HP neutro a risco continua somente enquanto o P&L esperado de 1 ano de um vault novo for positivo, o que vale enquanto a deriva log do BTC ficar acima de **−33,5%/ano com a taxa de 3%** e **−36,0%/ano com o teto de 8%** (fórmula fechada μ* = 52 × (ln(1 − taxa/104) − σ²/104); o Monte Carlo confirma o intervalo: P&L médio negativo a −35%, positivo a −30%). A banda de taxa compra apenas ~2,5 pontos de tolerância de deriva. Abaixo de cerca de −34% de deriva, HPs racionais abandonam no primeiro roll de −30% — e a resposta do design é a que já está em §6.4: o vault liquida, o usuário é ressarcido integralmente, o mint pausa, o redeem continua aberto. Esse é o fallback real, não a taxa.

**Achado 4 — risco de caminho: o HP precisa de bolso fundo.** A média é lisonjeira; o caminho é brutal. Mesmo num ano parado, **34,9%** dos HPs em algum momento perdem mais do que seus US$ 10.000 iniciais (P&L acumulado abaixo de −US$ 10.000), o percentil 10 do ano é **−136,4%**, e os top-ups brutos são em média **430% do capital inicial** (US$ 43.000 num vault de US$ 10.000) ao longo de 52 rolls. O HP típico precisa ter cerca de **US$ 6.600 de capital de reserva** (mediana do capital extra de pico) além do lock inicial pronto para injetar no pior ponto do ano — US$ 8.600 em média. Um HP pequeno com exatamente US$ 10.000 e sem reserva é eliminado pelo caminho, não pela expectativa. O recrutamento de HPs é, portanto, um problema de *capital*, não de taxa: o design precisa de HPs com reservas, ou de um mercado BULL2 que espalhe a posição entre muitos detentores (decidido em 2026-12-15: BULL2 negociável, §13).

Rode `python3 simulate.py` para reproduzir esta tabela, ou `python3 -m unittest discover -s tests -v` para a suíte completa de testes.

## 8. Fundo de seguro

- **Meta:** 10,5% da oferta de SATD, detida em BTC em um vault de reserva separado. O fundo **não** é um vault DLC: um DLC precisa de contraparte, e o fundo não tem nenhuma — é uma reserva de BTC simples, gasta somente em um default atestado pelo oráculo (spec §7).
- **Financiado por:** 50% das taxas de mint/redeem + 20% da taxa de estabilidade, até atingir a meta. A receita de taxas acumula em SATD no rollup e é convertida em BTC resgatando esse SATD por BTC pelo caminho normal de redeem (§7.2); o BTC é transferido para o vault do fundo.
- **Usado somente quando:** um movimento de gap ultrapassa o gatilho de roll antes que um roll possa ser executado — por exemplo, um flash crash de mais de 50% dentro de uma hora, com o TWAP do oráculo ainda em liquidação — e o total de BTC do vault vale menos do que o SATD emitido contra ele.
- **Se o fundo se esgotar:** o déficit restante é dividido pro-rata pelos detentores de SATD no resgate (um haircut transparente). Não há promessa de bailout. Isso está nos termos do token, e não escondido.

**Correção (revisão adversarial, 2026-12-09, achado C2).** A v0.1 afirmava que o fundo de 5% "cobre exatamente um gap crash até US$ 42.750" — isso tratava o fundo como US$ 500.000 constantes. Mas o fundo é detido em BTC, então no crash contra o qual ele protege, o seu próprio valor cai na proporção do preço: um fundo de BTC no valor de 5% da oferta na entrada vale apenas 2,375% da oferta a US$ 42.750, e paga US$ 237.500 contra um déficit de US$ 500.000. A cobertura do fundo é `fund_frac * (P1 / P0)` contra um déficit de `1 - 2 * (P1 / P0)`, então um fundo de 5% em BTC só chega ao break-even a US$ 43.902, e cobrir integralmente um gap até US$ 42.750 exige 10,53% da oferta em BTC aos preços de entrada. A meta é, portanto, **10,5% da oferta**, não 5% — e todos os números do fundo nesta seção, em §8.1, §9, §10, §12 e na spec são reescritos nessa base. Os números antigos são mantidos abaixo como comparação corrigida, para que o erro continue visível.

Exemplo: oferta de US$ 10.000.000, fundo de 10,5% em BTC na entrada (11,67 BTC, US$ 1.050.000 a US$ 90.000). Um gap crash até US$ 42.750 deixa um déficit de US$ 500.000; o fundo paga US$ 498.750 (seu BTC marcado a US$ 42.750) e os US$ 1.250 restantes são um haircut de 0,01%. Um gap até US$ 40.000 deixa um déficit de US$ 1.111.111; o fundo paga US$ 466.667 e os US$ 644.444 restantes são um haircut de 6,44% até que novas taxas reconstruam o fundo.

### Tabela de gap crash — verificada por simulação

Um gap crash salta abaixo do piso do DLC antes que um roll possa ser executado, então o déficit é real: o total de BTC do vault vale menos do que o SATD emitido contra ele. Por vault de US$ 10.000 emitido a US$ 90.000, com um fundo de 10,5% da oferta em BTC na entrada:

| Preço do BTC P1 | Variação | Total do vault | Déficit | Fundo paga (BTC marcado a P1) | Haircut |
|---|---|---|---|---|---|
| US$ 45.000 | -50,0% | US$ 10.000 | US$ 0 | US$ 0 | 0,00% |
| US$ 42.750 | -52,5% | US$ 9.500 | US$ 500 | US$ 499 | 0,01% |
| US$ 40.000 | -55,6% | US$ 8.889 | US$ 1.111 | US$ 467 | 6,44% |
| US$ 30.000 | -66,7% | US$ 6.667 | US$ 3.333 | US$ 350 | 29,83% |

Para comparação, o fundo de 5% da v0.1, modelado corretamente em BTC (5,56 BTC por oferta de US$ 10.000.000): a US$ 42.750 ele paga US$ 237.500 e deixa um haircut de 2,63% (o documento afirmava 0%); a US$ 40.000 ele paga US$ 222.222 e deixa 8,89% (afirmava 6,11%); a US$ 30.000 ele paga US$ 166.667 e deixa 31,67% (afirmava 28,33%). O seu preço de break-even é US$ 43.902, não US$ 42.750. A fração do déficit é `1 - 2 * (P1 / P0)`, então ela cresce duas vezes mais rápido do que a queda do preço abaixo do piso — e o valor do próprio fundo encolhe na mesma taxa, o que explica por que a meta precisou quase dobrar. O fundo é um amortecedor para gaps moderados, não uma garantia contra um gap extremo: cobrir integralmente um gap até US$ 30.000 exigiria um fundo de 100% da oferta em BTC. É por isso que o roll antecipado a ±30% e o TWAP de 1 hora importam: o vault nunca deve ficar parado no piso esperando um gap.

### 8.1 Velocidade de formação e de recomposição do fundo — verificada por simulação

O fundo começa em zero. Sua receita é 20% da taxa de estabilidade (padrão de 3% ao ano) mais 50% das taxas de mint e de redeem (0,10% cada) sobre o giro. Isso é dinheiro lento: em uma oferta de US$ 10.000.000, o fundo cresce **0,60% da oferta por ano sem giro, 0,70% com a oferta inteira girando uma vez por ano, 1,10% com giro anual de 5x e 1,80% com giro mensal completo (12x)**.

| Giro anual (oferta emitida E resgatada) | Receita do fundo | Anos para atingir a meta de 10,5% a partir do zero |
|---|---|---|
| 0x (sem giro) | 0,60% da oferta / ano (US$ 60.000) | 17,50 |
| 1x | 0,70% / ano (US$ 70.000) | 15,00 |
| 5x | 1,10% / ano (US$ 110.000) | 9,55 |
| 12x (giro mensal completo) | 1,80% / ano (US$ 180.000) | 5,83 |

Um saque também é lento para recompor. Depois de um saque de US$ 200.000 (fundo de US$ 1.050.000 → US$ 850.000 em uma oferta de US$ 10.000.000), recompor os US$ 200.000 leva **3,33 anos sem giro, 2,86 com 1x, 1,82 com 5x e 1,11 com 12x**.

Consequência para o design: **o fundo precisa ser constituído (seeded) até a sua meta de 10,5% antes que o teto de oferta suba acima de US$ 100.000** (ver §12, Fase 3). Lançar com o teto de US$ 100.000 e o fundo vazio deixaria os primeiros detentores sem amortecedor contra gap crash por anos. A constituição pode vir da alocação de lançamento (por exemplo, os hedge providers fundadores apresentam os primeiros 10,5% como parte do seu colateral) ou de manter o teto em US$ 100.000 até que a receita de taxas forme o fundo — o mecanismo é uma decisão da Fase 3, mas o requisito já está no design: nenhuma elevação de teto sem o fundo completo.

Execute `python3 simulate.py` para reproduzir esta tabela, ou `python3 -m unittest discover -s tests -v` para a suíte completa de testes.

## 9. Parâmetros (v0.1)

| Parâmetro | Valor | Por quê |
|---|---|---|
| Colateral por lado | 100% do valor emitido | Total travado de 200%, usuário eficiente em capital a 1:1 |
| Intervalo do DLC | [0,5x, 2,0x] P0 | HP zera a -50%, usuário permanece inteiro; teto a +100% |
| Ciclo de roll | 7 dias | Curto o bastante para limitar o drift do oráculo; "longo o bastante para limitar as taxas" só vale se os rolls forem gratuitos — ver §6.5 |
| Gatilho de roll antecipado | ±30% em relação a P0 | Bem dentro do intervalo, deixa 20 pontos de margem até o piso |
| Limiar do oráculo | 5-de-7 FROST, 6-de-7 sob estresse | Nenhum oráculo sozinho pode mentir; sob estresse é preciso supermaioria |
| TWAP do oráculo | 1 hora | Elimina manipulação por pico isolado |
| Atualidade da atestação | Janela do TWAP termina no máximo 10 min antes da assinatura | Limita a defasagem; mesmo o máximo permitido custa +4,12 pontos de perda ao usuário em um crash de -30%/h (§5.3) |
| Circuit breaker | >20% em 1h (TWAP) | Lê o TWAP: a leitura dentro da janela precisa de um movimento do spot de ±40% na hora, a leitura hora contra hora precisa de ±20% — a spec precisa definir qual (§5.6) |
| Fonte de preço do oráculo | Mediana de 4, descarte >1% da mediana | 1 fonte ruim: distorção de 0,00%; 2: até 1,0101% para cima / 0,9901% para baixo, fontes honestas iguais; 3: o empurrão integral; uma divisão 2-2 esvazia o conjunto de descarte (§5.7) |
| Taxa de mint / redeem | 0,10% cada | Paga o fundo de seguro + HP |
| Taxa de estabilidade | 1–8% ao ano, padrão 3% | Algorítmica conforme a liquidez de HP — mas §7.5 mostra que a banda mal move a participação de HPs: desnecessária em anos parados ou de alta, insuficiente num bear profundo |
| Limiar de abandono do HP | ≈ −34% de deriva log do BTC/ano com taxa de 3% (−36% com 8%) | Abaixo disso, um HP racional fica com o pagamento de US$ 4.000 num roll de −30% em vez de injetar US$ 6.000 (§7.5) |
| Meta do seguro | 10,5% da oferta (BTC ao preço de entrada) | Cobre um gap crash até US$ 42.755 (-52,5%) a partir da entrada; um fundo de 5% em BTC só chegaria ao break-even a US$ 43.902 e deixaria um haircut de 2,63% a US$ 42.750 |
| Constituição do fundo de seguro | 10,5% da oferta antes de o teto subir acima de US$ 100 mil | Só a receita de taxas leva 5,8–17,5 anos para formar o fundo (ver §8.1) |
| Janela de forced exit | 7 dias (requisito) | Emulado só para o usuário do vault, depois da janela, relógio atestado; saída de detentor ancorada na L1 não demonstrada |
| Tetos de oferta (em fases) | US$ 100 mil → US$ 1 mi → US$ 10 mi | Contradiz imutabilidade simples a menos que o avanço seja código autônomo on-chain; factível, não implementado (§2.4) |

## 10. Riscos

| Risco | Probabilidade | Mitigação |
|---|---|---|
| Conluio de 5-de-7 oráculos | Baixa, mas é o principal risco residual | Oráculos independentes, chaves/fontes públicas, 6-de-7 sob estresse, pausa de disputa |
| Atestação do oráculo desatualizada / atraso do TWAP em movimento rápido | Média | Quantificado em §5.3–§5.4: -30% em 1h custa ao usuário 17,65% mesmo com liquidação imediata; um atraso de 72h no fallback com mais -30% custa 42,35%. O fundo de seguro não cobre defasagem. Candidatos a mitigação quantificados em §5.4 — (a) TWAP de 15 min reduz a perda para 5,08%, (b) spot do fim da janela para 0,00% se o spot for honesto, (c) nova atestação só ajuda se o movimento reverter — (a) decidida em 15/12/2026 para a Fase 2 (DECISIONS.md §3), vencimento e defasagem residual em remediação de 17/12/2026. Atraso do gatilho de roll (§6.2): num crash rápido e sustentado, o roll por TWAP só dispara depois que o spot passa o piso de 0,50× (spot a 0,40× no gatilho, qualquer taxa); crashes lentos fazem o roll a tempo. O candidato (b) dispararia antes (0,61 h num crash de -30%/h vs o piso a 1,67 h) — evidência para a Fase 2, não decidido. Leitura do circuit breaker (§5.6): na leitura dentro da janela, um crash de -30%/h nunca dispara o disjuntor, então o mint não pausa e a liquidação continua 5-de-7. |
| Divisão de fontes do oráculo (2-2) / descarte da mediana esvazia | Baixa | Mediana + descarte de 1% esvazia o conjunto quando a amostra se divide 2-2 com os grupos a mais de 2,0202% de distância, medidos a partir do grupo mais baixo (exatamente 2% ainda atesta); desde 17/12/2026 isso é sem preço, fail closed (o fallback antigo atestava +21,43% no caso de duas fontes congeladas, §5.7); o risco residual é vivacidade, não liquidação contestada. |
| Flash crash >50% em <1h, antes do roll | Baixa | Roll antecipado a ±30%, TWAP de 1h, fundo de seguro de 10,5%, haircut pro-rata como último recurso |
| Liquidez de HP seca (ninguém quer long 2x em bear market) | Média | Quantificado em §7.5: a banda de taxa de 1–8% é quase irrelevante — a taxa de equilíbrio é negativa em anos parados ou de alta (o HP supera o hold com taxa zero), mas de +18,9% ao ano num ano de deriva de −50%, acima do teto de 8%. HPs abandonam abaixo de cerca de −34% de deriva log/ano (−36% com o teto de 8%). O fallback real é o do design: vault liquida, usuário ressarcido, mint pausa, redeem continua aberto |
| HP não consegue fazer top-up em um roll em tendência de baixa sustentada | Média | Roll falha de forma segura: vault é liquidado, usuário resgatável imediatamente; mint pausa até que um HP capitalizado apresente colateral (§6.4). Cada perna de -30% custa ao HP US$ 6.000 por vault de US$ 10.000, sem limite |
| Fundo de seguro começa vazio no lançamento | Média | Fundo constituído até a meta de 10,5% antes de o teto subir acima de US$ 100.000 (§8.1); só a receita de taxas precisa de 5,8–17,5 anos |
| Bug de implementação em DLC / Taproot | Média | Biblioteca DLC em Rust, 2 auditorias independentes, verificação formal da matemática de pagamento, bug bounty, tetos em fases |
| Bug no ZK rollup / BitVM2 ou censura do sequenciador | Média | Forced exit é requisito, não demonstrado para detentores (ver §3.1); o rollup não detém BTC; uma CET ainda precisa de atestação do oráculo |
| SATD perde o peg em mercados secundários se o redeem for lento | Baixa | Redeem on-chain e permissionless; arbitragem em §7.3; taxa de redeem de só 0,10% |
| Regulatório | Incerta | Sem fiduciário, sem banco, sem emissor detendo fundos de usuários; mint/redeem é uma interação com smart contract. Revisão jurídica necessária por jurisdição antes de qualquer lançamento público. Este documento não é aconselhamento jurídico. |

### 10.1 Risco pós-quântico — honesto e curto

Um computador quântico criptograficamente relevante (CRQC) rodando o algoritmo de Shor quebra Schnorr/Taproot, FROST e provas ZK clássicas. Os vaults do SATD expõem uma chave Taproot na L1, então um CRQC ameaçaria o próprio lastro, exatamente como ameaça toda chave exposta do Bitcoin — o SATD não é especial aqui, e fingir o contrário em qualquer direção seria teatro. Classificação: **impossível de consertar dentro deste projeto hoje** (nenhum esquema de assinatura pós-quântica está ativo no Bitcoin; uma migração depende de um soft fork futuro e do amadurecimento de provas pós-quânticas). Mitigações factíveis que só encolhem a exposição, e não devem ser vendidas como conserto: vaults curtos com chaves novas a cada roll (cada chave vive cerca de 7 dias, embora os fundos rolem para uma nova chave exposta) e escolhas de chave e prova substituíveis no nível da spec, para adotar um fork futuro. Se um prazo crível de CRQC ficar menor que um ciclo de vault mais um encerramento ordenado, a resposta correta é parar de emitir e encerrar, não remendar em volta de Shor.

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

- **Fase 0 — Spec + simulação (feita):** este whitepaper + `simulate.py`.
- **Remediação de auditoria (17/12/2026, atual):** duas passagens independentes mostraram que o design de dólar fungível ainda não fechava; a remediação e sua classificação limitada pela evidência estão em [AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md). Nenhuma implantação decorre dela automaticamente.
- **Fase 1 — Protótipo DLC na Signet:** DLC com oráculo único, roll manual, 1 vault, sem valor real. Provar a matemática de pagamento na testnet do Bitcoin. As interfaces estão definidas em [DLC_ORACLE_SPEC.md](DLC_ORACLE_SPEC.md) (em inglês; termos do vault, CETs, formato de atestação do oráculo, motor do rollup, subconjunto da Fase 1 na §10); a sequência de construção está em [PHASE1_PLAN.md](PHASE1_PLAN.md) (em inglês; pacotes de trabalho WP1–WP7, testes de aceitação, critérios de saída).
- **Fase 2 — Oráculo com limiar + testnet do rollup:** oráculo FROST 5-de-7, auto-roll, mint/redeem na testnet de um ZK rollup. Regra de defasagem do oráculo decidida a partir das opções quantificadas de §5.4. Calibração da taxa do HP decidida a partir de §7.5: a banda de 1–8% não segura HPs num bear profundo, então a Fase 2 decide se alarga a banda, recruta HPs com reservas, ou aceita pausas de mint em anos de bear (negociabilidade do BULL2 decidida em 2026-12-15: negociável a partir do deploy da Fase 2, DECISIONS.md §2). Testnet pública, bug bounty.
- **Fase 3 — Auditoria + mainnet guardada:** 2 auditorias independentes + verificação formal da fórmula de pagamento. Teto de oferta de US$ 100.000 em código imutável. BTC real, usuários reais, limitado. O fundo de seguro é constituído até a sua meta de 10,5% antes de o teto subir acima de US$ 100.000 (§8.1).
- **Fase 4 — Escalar só com evidência:** 6 meses sem saque do fundo de seguro e sem depeg >1% por >1 hora → teto de US$ 1.000.000. Mais 6 meses limpos → teto de US$ 10.000.000. Qualquer saque do seguro pausa a escala até um post-mortem público.
- **Fase 5 — Sem nova escala sem uma segunda auditoria** após qualquer mudança material no conjunto de oráculos, no rollup ou na biblioteca DLC.

## 13. Decisões (registradas; antes em aberto)

Decididas em 2026-12-15 e registradas em
[DECISIONS.md](DECISIONS.md); cada uma é reversível pelo
responsável pelo projeto antes do deploy da Fase 2, e nenhuma
delas faz deploy de nada nem toca fundos reais:

1. **Nome / ticker:** Satoshi Dollar (SATD) é o nome em uso.
2. **Escolha do rollup: Citrea** como alvo da Fase 2 (Alpen
   Strata como reserva; rollup BitVM2 próprio rejeitado). Isso
   decide a prova da ponte, e não a matemática do DLC. Os
   gatilhos de reavaliação estão em DECISIONS.md §1.
3. **Token do HP: o BULL2 é negociável** a partir do deploy da
   Fase 2 (a Fase 1 segue só contabilidade), sob as restrições
   de DECISIONS.md §2 — a transferência nunca move as obrigações
   de contraparte do DLC, e ele nunca deve ser vendido como
   produto de rendimento.
4. **Defasagem do oráculo:** TWAP de 15 minutos em horas de
   estresse (DECISIONS.md §3).
5. **Construir em público:** whitepaper + código publicados,
   contribuidores convidados, com tetos em fases e auditorias
   antes de qualquer BTC real.
6. **Critério 1 da Fase 1:** a perna ao vivo em notional menor
   no Signet foi aceita pelo responsável em 2026-12-16 como
   satisfazendo a intenção do critério (DECISIONS.md §4); a
   corrida em notional canônico no Signet é limite pós-v1.0
   registrado, não trava.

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
