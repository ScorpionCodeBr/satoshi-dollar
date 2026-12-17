# Satoshi Dollar (SATD)

**Um dólar lastreado em bitcoin — sem banco, sem custodiante, sem BTC embrulhado e sem nenhuma empresa no controle.**

1 SATD = US$ 1,00. O BTC nunca sai do Bitcoin. O hedge é peer-to-peer. As regras são código imutável.

> **Status: Design v0.1 — não implantado, não auditado, nenhum token existe, nenhum fundo real.**
> Este repositório contém o documento de design, uma simulação verificada e protótipos não auditados: a Fase 1 roda na Signet, só com moedas de teste, e a Fase 2 (oráculo de limiar, keeper e motor do rollup) é emulação local. Nada disso é mainnet. Não envie fundos para nenhum endereço que afirme ser SATD.

Versão em inglês: [README.md](README.md) · Design completo: [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md) · [WHITEPAPER.md](WHITEPAPER.md)

## O que é SATD?

SATD é uma stablecoin em dólar lastreada 1:1 em valor por bitcoin. Você trava BTC, emite dólares. Você queima dólares, recebe BTC de volta. Não há reserva em fiduciário, conta em banco nem emissor detendo seus fundos.

A maioria dos dólares lastreados em BTC mantém um ponto de confiança: uma federação de ponte, um custodiante ou uma corretora centralizada fazendo o hedge. SATD foi desenhado para remover os três.

## Como funciona — três peças

1. **Vault DLC na L1 do Bitcoin.** Você trava BTC em um endereço Taproot 2-de-2 (você + um provedor de hedge). Sem BTC embrulhado, sem ponte. Somente uma assinatura do oráculo pode liberar a divisão correta.
2. **Um hedge via DLC, e não um perpétuo em corretora centralizada.** O provedor de hedge trava a mesma quantidade de BTC. Se o BTC cair, ele paga a você. Se o BTC subir, você paga a ele. Os dois lados são totalmente colateralizados — o provedor é, na prática, uma posição comprada 2x em BTC, emitida como o token **BULL2**.
3. **Emissão em um ZK rollup ancorado no Bitcoin, com contratos imutáveis.** Mint, redeem, rollover e arbitragem de peg são código permissionless. Sem chave de administrador, sem proxy de upgrade, sem voto de governança que possa congelar resgates. Se o sequenciador do rollup censurar você, é possível fazer forced exit para a L1 com uma prova BitVM2 em até 7 dias.

O oráculo é o último ponto de confiança, e ele é minimizado, não escondido: **5 de 7 oráculos independentes** precisam assinar o mesmo preço (Schnorr com limiar FROST), usando um TWAP de 1 hora dos preços à vista de Binance, Coinbase, Kraken e Bitstamp.

## Exemplo trabalhado — verificado por simulação

Emitir **US$ 10.000 em SATD com BTC a US$ 90.000**:

- Você trava **0,111111 BTC**. O provedor de hedge trava **0,111111 BTC**. Total travado: 0,222222 BTC (US$ 20.000).
- BTC cai 10% para **US$ 81.000**: você fica com **0,123457 BTC = US$ 10.000**. O provedor fica com 0,098765 BTC = US$ 8.000 (**-20%**).
- BTC sobe 10% para **US$ 99.000**: você fica com **0,101010 BTC = US$ 10.000**. O provedor fica com 0,121212 BTC = US$ 12.000 (**+20%**).
- BTC cai 50% para **US$ 45.000**: você fica com todos os 0,222222 BTC = US$ 10.000. O provedor fica com US$ 0.
- BTC sobe 100% para **US$ 180.000**: você fica com 0,055556 BTC = US$ 10.000. O provedor fica com US$ 30.000 (+200%).

Você permanece em US$ 10.000 dentro do intervalo do DLC de [0,5x, 2,0x] o preço de entrada. O vault faz roll a cada 7 dias, ou antecipado a ±30%, então nunca espera até a borda. Em um mercado lateral (BTC US$ 90.000 → 99.000 → 81.000 → 90.000), você permanece em US$ 10.000 sem volatility decay.

## Taxas

Para US$ 10.000 em 30 dias:

| Taxa | Alíquota | Custo |
|---|---|---|
| Mint | 0,10% | US$ 10,00 |
| Taxa de estabilidade para o provedor de hedge | 3,00% ao ano (padrão; 1–8% algorítmica) | US$ 24,66 |
| Redeem | 0,10% | US$ 10,00 |
| **Total** | | **US$ 44,66** |

Um fundo de seguro tem como meta 10,5% da oferta em BTC, financiado pelas taxas, para cobrir gap crashes. Se ele se esgotar, qualquer déficit restante é dividido pro-rata pelos detentores no resgate — um haircut transparente, declarado desde o início, e não um bailout escondido.

Dois achados da simulação de vários rolls (§6.4, §8.1 do whitepaper): em uma tendência de baixa sustentada, o hedge provider precisa injetar US$ 6.000 por perna de -30% em um vault de US$ 10.000 — sem limite, US$ 28.000 injetados após três pernas, com P&L líquido de -US$ 18.000 — e o fundo leva 5,8–17,5 anos para se formar só com a receita de taxas, então ele precisa ser constituído até a meta de 10,5% antes de o teto de oferta subir acima de US$ 100.000.

## Limites honestos

SATD é **trust-minimized (confiança minimizada), e não 100% trustless**. Essa afirmação seria falsa para qualquer peg em dólar, porque o preço do dólar é um dado externo. A confiança residual é:

- **Conluio de 5-de-7 oráculos** — cinco oráculos independentes assinando o mesmo preço falso poderiam roubar até o limite do intervalo do DLC.
- **Um bug crítico** no código do DLC, do ZK rollup ou do BitVM2.

Também não há implantação ativa, auditoria nem garantia de que os números se mantenham em produção. A oferta é liberada em fases com tetos imutáveis — US$ 100 mil, depois US$ 1 mi, depois US$ 10 mi — só após auditorias e histórico operacional limpo. Ver [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md) §10–§12 para riscos e roadmap.

## Rodar a simulação

A matemática de pagamento do whitepaper (§4.3, §5.2, §5.3, §5.4, §5.5, §5.6, §5.7, §6.2, §6.3, §6.4, §6.5, §7.4, §7.5, §8, §8.1) é verificada por `simulate.py` e coberta por uma suíte de testes em `tests/test_simulate.py` (121 testes, só biblioteca padrão; Python 3.10 ou mais novo). Sem chamadas de rede, sem fundos reais. As mesmas cinco linhas de liquidação da §8 também são reproduzidas em satoshis inteiros pelo protótipo Rust (`prototype/satd-vault`, 82 testes) — ver [PHASE1_PLAN.md](PHASE1_PLAN.md) WP2.

```bash
python3 simulate.py --quick   # primeira olhada, cerca de um segundo
python3 simulate.py           # rodada completa de referência (Monte Carlo)
python3 -m unittest discover -s tests -v
```

Ele imprime a tabela de liquidação (US$ 81 mil / 99 mil / 45 mil / 180 mil / 117 mil), o rollover em duas pernas (US$ 90 mil → 117 mil → 81 mil), o caminho lateral de 30 dias e o total de taxas de US$ 44,66 — todos iguais aos do whitepaper. Ele também imprime a tabela de gap crash da §8: o fundo de seguro de 10,5% em BTC cobre um gap crash até US$ 42.755 (-52,5%) a partir de uma entrada a US$ 90.000; um gap até US$ 40.000 deixa um haircut de 6,44% depois que o fundo paga, e um gap até US$ 30.000 deixa um haircut de 29,83%. A cadeia de vários rolls da §6.4 (três pernas de -30%: HP injeta US$ 28.000, P&L líquido de -US$ 18.000) e a tabela de formação/recomposição do fundo da §8.1 (meta de 10,5% em 5,83–17,50 anos, conforme o giro) também são impressas. A comparação de mitigações da defasagem da §5.4 também é impressa: numa hora de crash de -30%, o TWAP de 15 minutos reduz a perda do usuário de 17,65% para 5,08%, o spot do fim da janela para 0,00%, e a nova atestação só ajuda se o preço parar de cair ou se recuperar. Mais dois achados também são impressos: o atraso do circuit breaker da §5.6 (o disjuntor de 20% lê um TWAP, então a leitura dentro da janela precisa de um movimento do spot de ±40% na hora e nunca dispara num crash de -30%/h, enquanto a leitura hora contra hora dispara na segunda verificação horária) e a robustez da mediana da §5.7 (uma fonte de preço ruim não consegue mover a mediana atestada, duas podem distorcê-la em 1,00% sem acionar o descarte de 1%, três são donas dela, e uma divisão 2-2 com fontes congeladas esvazia o conjunto de descarte e recorre à mediana sem filtro, US$ 76.500 no caso do crash). Um terceiro achado também é impresso: o custo do roll da §6.5 — o desenho nunca diz se um roll cobra taxa, e a tabela de US$ 44,66 da §7.4 só vale se os rolls forem gratuitos; com redeem+mint, o custo em 30 dias é US$ 130,37, o detentor perde 9,89% da paridade por ano com taxas de roll, o fundo atinge a meta de 10,5% em 1,81 ano em vez de 17,50, e só o custo na L1 é US$ 6,66 por roll a 20 sats/vB (3,47% do nocional por ano).

## Repositório

| Arquivo | O que é |
|---|---|
| [WHITEPAPER.md](WHITEPAPER.md) | Design completo, em inglês americano |
| [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md) | Design completo, em português |
| [README.md](README.md) | Este arquivo, em inglês americano |
| [README.pt-BR.md](README.pt-BR.md) | Este arquivo |
| [DLC_ORACLE_SPEC.md](DLC_ORACLE_SPEC.md) | Especificação de interfaces DLC / oráculo (em inglês): termos do vault, CETs, formato de atestação, motor do rollup, subconjunto da Fase 1 |
| [PHASE1_PLAN.md](PHASE1_PLAN.md) | Plano de implementação da Fase 1 (em inglês): protótipo DLC na Signet, pacotes de trabalho WP1–WP7, testes de aceitação, critérios de saída |
| [simulate.py](simulate.py) | Simulação do vault DLC (verificada) |
| [tests/test_simulate.py](tests/test_simulate.py) | Suíte de testes da matemática de pagamento, cadeia de rolls, taxas, fundo de seguro, defasagem do oráculo, mitigações da defasagem, atraso do gatilho de roll, quantização das CETs, economia do hedge provider, atraso do circuit breaker, robustez da mediana e custo do roll (121 testes) |
| [tests/test_signet_env.py](tests/test_signet_env.py) | Suíte de testes da verificação de ambiente do WP1 (5 testes) |
| [tests/test_check_docs.py](tests/test_check_docs.py) | Suíte de testes da verificação de consistência da documentação: a contagem de testes declarada de cada suíte Python e do vault Rust é exigida nos dois idiomas do README, e todo arquivo markdown do repositório tem os links verificados (8 testes) |
| [prototype/satd-vault](prototype/satd-vault) | Crate Rust (WP2): `VaultTerms`, a grade de 301 CETs em satoshis inteiros, agregação de chaves MuSig2, assinaturas adaptadoras e o construtor manual de transações CET com o sighash BIP-341 real (82 testes) |
| [prototype/RUST_DLC_EVALUATION.md](prototype/RUST_DLC_EVALUATION.md) | Avaliação do rust-dlc 0.8: compila como `dlc`, não compila como `dlc-manager` no Rust estável atual, e sua maquinaria de CETs é baseada em ECDSA, não no desenho Taproot/Schnorr da especificação |
| [scripts/check_signet_env.py](scripts/check_signet_env.py) | Verificação de ambiente do WP1: informa quais pré-requisitos da Signet estão presentes na máquina |
| [scripts/check_docs.py](scripts/check_docs.py) | Verificação de consistência da documentação: links relativos, contagens de testes declaradas no README e documentos obrigatórios linkados |
| [prototype/WP1_ENVIRONMENT.md](prototype/WP1_ENVIRONMENT.md) | Preparação do WP1: resultado da verificação de ambiente, passos de instalação, regras de faucet e de chaves |
| [DECISIONS.md](DECISIONS.md) | Registro de decisões de 15/12/2026 (em inglês): rollup, BULL2, atraso do oráculo |
| [OPERATIONS.md](OPERATIONS.md) | Manual do operador (em inglês): mapa de componentes, comandos de teste verificados, persistência/backup/restauração de estado, roteiros de incidente (circuit breaker, defasagem do oráculo/níveis de fallback, saque do fundo de seguro/haircut, forced exit, estado corrompido, recuperação de nonce queimado), regras de manuseio de chaves, sinais de monitoramento e a checklist de prontidão pré-mainnet pós-v1.0 |
| [prototype/frost](prototype/frost) | Protótipo do oráculo de limiar da Fase 2: assinatura FROST (chaves por nível — normal 5-de-7 / estresse 6-de-7 / fallback 4-de-7), DKG por nível com adjudicação de reclamações integrada ao transporte (evidência por revelação do dealer, tetos de revelação, broadcasts julgados no coordenador e em cada endpoint, acordo de digest de veredito de todos os participantes antes da finalização) e camada de transporte/sessão (shares da rodada 2 criptografadas, coordenador sem poder descriptografá-las), coordenador de sessão de assinatura, evidência de preço da atestação v2 e atestação de resultado por nível (anúncios de nonce pré-financiamento, pontos adaptadores das CETs, registros duráveis de queima opt-in), tudo sobre canais autenticados em que cada assinante detém só a própria share, agora também sobre framing TCP por socket comprovado em loopback (prefixo de comprimento, prazos, fail-closed; não é transporte de produção), com sessões completas de assinatura, DKG, evidência e resultado conduzidas sobre sockets loopback nos testes, mais resharing proativo (polinômios delta de constante zero, desqualificação por reclamação com teto de revelações, mesma chave de grupo) sobre os canais autenticados entre pares, com acordo de digest do transcript antes da derivação, mais certificados de rotação de chave de identidade do roster assinados pelas duas chaves e encadeados a partir de um roster genesis fixado (432 testes, não auditado) |
| [prototype/cli](prototype/cli) | CLI da Fase 1 e ledger local: conduz um vault por propose/fund/activate/settle/roll/redeem contra um ledger JSON local, só Signet, só contabilidade — nunca detém BTC e não emite token (174 testes) |
| [prototype/satd-oracle](prototype/satd-oracle) | Ferramentas de atestação de oráculo único da Fase 1: registros de anúncio e atestação para o ensaio na Signet (80 testes) |
| [prototype/keeper](prototype/keeper) | Protótipo da política do keeper da Fase 2: política de atestação por nível de limiar, seleção do TWAP de estresse, verificações de auto-roll (96 testes) |
| [prototype/engine](prototype/engine) | Motor emulado do rollup da Fase 2: saldos de SATD, séries de BULL2 negociáveis por vault, divisão de taxas com distribuição da taxa de estabilidade ao provedor de hedge pelo fee sink, fundo de seguro, haircuts, rolls, circuit breaker e o forced exit de 7 dias em centavos inteiros com registro de eventos auditável, além de uma ponte que sincroniza os registros de vault da Fase 1 para o motor, persistência durável de escritor único e intenções de usuário assinadas com proteção contra replay persistidas atomicamente com o ledger (160 testes, só emulação, sem implantação) |
| [LICENSE](LICENSE) | MIT |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Como contribuir |
| [SECURITY.md](SECURITY.md) | Como reportar vulnerabilidades |
| [CHANGELOG.md](CHANGELOG.md) | Histórico de mudanças (em inglês): design, simulação, Signet e emulação local, por data |

## Decisões

- **Rollup:** decidido em 15/12/2026 por delegação técnica (reversível pelo dono do projeto) — Citrea como alvo da Fase 2, Alpen Strata como reserva, BitVM2 próprio rejeitado; ver [DECISIONS.md](DECISIONS.md).
- **BULL2:** decidido em 15/12/2026 — token negociável a partir da implantação do rollup na Fase 2; a Fase 1 continua só contabilidade.
- **Atraso do oráculo:** decidido em 15/12/2026 — TWAP de 15 minutos quando o movimento de 1 hora passa de 20%, disjuntor lido hora contra hora; a Fase 1 mantém o TWAP de 1 hora.
- **Ordem de construção:** primeiro o protótipo DLC na Signet, depois a testnet com oráculo de limiar, depois auditoria e mainnet guardada.

## Aviso legal

Este é um documento de design, e não uma oferta de investimento nem aconselhamento financeiro ou jurídico. SATD não existe como token implantado. O design não foi auditado. Os números são simulações com base nas premissas declaradas, e não garantias. Nunca envie fundos para nenhum endereço que afirme ser SATD.
