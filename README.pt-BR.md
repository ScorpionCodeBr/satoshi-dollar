# Satoshi Dollar (SATD)

**Um design de dólar lastreado em bitcoin — buscando nenhum banco, nenhum custodiante, nenhum BTC embrulhado e nenhuma empresa no controle. Isso é o objetivo, não uma propriedade provada hoje (ver Status e Limites honestos).**

**Segurança é o produto** (decisão do dono, 17/12/2026): nenhum SATD nasce sem cobertura integral do que o roubo alcança; o stake postado é o teto do supply, cobertura parcial não é um plano, e crescer devagar é melhor que emitir descoberto — [prototype/remediation/SECURITY_PROFILE.md](prototype/remediation/SECURITY_PROFILE.md).

A meta é 1 SATD = US$ 1,00 — uma meta que a matemática sustenta só dentro de limites declarados, nunca uma garantia. O BTC é desenhado para nunca sair do Bitcoin, o hedge é peer-to-peer e as regras devem ser código imutável.

> **Status: design + protótipos, remediação de auditoria implementada com lacunas nomeadas (17/12/2026) — não implantado, nenhum token existe, nenhum fundo real.**
> O que "v1.0" significou aqui, exatamente: os documentos de design e os protótipos das Fases 1/2 foram concluídos contra o escopo que eles próprios declaravam (ensaio na Signet com moedas de teste; oráculo de limiar, motor de rollup emulado e keeper em emulação local). Nunca significou uma stablecoin implantável ou auditada externamente. Duas passagens independentes de auditoria em 17/12/2026 mostraram então que o design como estava escrito ainda **não** fecha como dólar fungível: entre outros achados, um detentor secundário não tem direito executável sobre a perna L1 de um vault, a liquidação não extingue o token correspondente, as duas partes do DLC juntas podem gastar o colateral pelo caminho cooperativo da chave, o consenso de preço entre os oráculos não é especificado e as caudas fora do intervalo do DLC não têm saída na L1. A remediação desses achados está registrada em [AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md) (em inglês), com cada afirmação classificada como provada, factível e implementada em simulação/regtest, conjectura plausível ou impossível hoje. Implantação, auditoria externa, um conjunto de oráculos vivo e fundos reais continuam pós-v1.0 e exigem decisão expressa e separada do dono. Não envie fundos para nenhum endereço que afirme ser SATD.
>
> **Resultado da remediação (17/12/2026), limitado à evidência.** O buraco de conluio e as caudas foram fechados em um **vault guardado** redesenhado, provado em regtest do Bitcoin Core: sem caminho de chave gastável, uma folha de script exigindo usuário + provedor de hedge + pelo menos 5 de 7 chaves de guardas, toda liquidação (603 resultados, caudas incluídas) pré-assinada com adaptador antes do financiamento, e a perna do detentor pagando um escrow que pagou um detentor secundário no ensaio — ver [prototype/remediation/GUARDED_VAULT.md](prototype/remediation/GUARDED_VAULT.md) (em inglês). Consenso de preço (Rodada 0), preço de entrada autenticado, fim do nível 4-de-7, fontes de preço fail-closed, buffer de estabilidade pré-financiado, rolls gratuitos, perda socializada pro-rata, BULL2 de ciclo único e fila de resgate forçado do detentor estão implementados como protocolo testado, simulação ou emulação. **Não fechado:** essas peças ainda não estão fiadas em um sistema só (buffer e escrow do HP não estão nas CETs em Rust, transporte v3 e cobertura de subconjuntos não estão fiados, sem construtor de financiamento v2, sem backtest histórico, sem protocolo de ponte, custódia do fundo aberta), os proventos do escrow são custódia de limiar, e nada é auditado externamente ou implantado. A tabela completa e a lista de lacunas estão no registro de remediação.

Versão em inglês: [README.md](README.md) · Design completo: [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md) · [WHITEPAPER.md](WHITEPAPER.md)

## O que é SATD?

SATD é o design de uma stablecoin em dólar lastreada 1:1 em valor por bitcoin só dentro do intervalo do DLC de [0,5x, 2,0x] o preço de entrada, e só quando o oráculo atesta a tempo e o roll ou a liquidação de fato acontece. Fora desse intervalo, ou quando esses passos falham, detentores podem sofrer haircut ou ficar sem liquidação no peg — as caudas do vault guardado estão provadas em regtest, mas ainda não ligadas em um sistema único (ver Status e Limites honestos). No design, você trava BTC, emite dólares; queima dólares, recebe BTC de volta, sem reserva em fiduciário, conta em banco nem emissor detendo seus fundos — enquanto a custódia das chaves do fundo de seguro continua peça aberta, então "sem custodiante" não vale hoje para o sistema inteiro.

A maioria dos dólares lastreados em BTC mantém um ponto de confiança: uma federação de ponte, um custodiante ou uma corretora centralizada fazendo o hedge. SATD foi desenhado para remover os três.

## Como funciona — três peças

1. **Vault DLC na L1 do Bitcoin.** Você trava BTC em um endereço Taproot 2-de-2 (você + um provedor de hedge). Sem BTC embrulhado, sem ponte. Uma transação de liquidação pré-assinada (CET) precisa de uma atestação do oráculo para liberar a divisão correta — mas, como especificado originalmente, as duas partes juntas também poderiam gastar o colateral cooperativamente pelo caminho da chave Taproot, que é exatamente o buraco de conluio apontado pela auditoria de 17/12/2026. O vault guardado v2 fecha isso em regtest — chave NUMS não gastável, uma folha exigindo usuário + provedor de hedge + pelo menos 5 de 7 chaves de guardas, todas as liquidações pré-assinadas com adaptador — e o Bitcoin Core rejeitou o roubo do par; o serviço de guardas vivo, o construtor de financiamento e a fiação com o motor ainda não existem ([prototype/remediation/GUARDED_VAULT.md](prototype/remediation/GUARDED_VAULT.md), em inglês).
2. **Um hedge via DLC, e não um perpétuo em corretora centralizada.** O provedor de hedge trava a mesma quantidade de BTC. Se o BTC cair, ele paga a você. Se o BTC subir, você paga a ele. Os dois lados são totalmente colateralizados — o provedor é, na prática, uma posição comprada 2x em BTC, emitida como o token **BULL2**.
3. **Emissão em um ZK rollup ancorado no Bitcoin, com contratos imutáveis.** Mint, redeem, rollover e arbitragem de peg são desenhados como código permissionless, sem chave de administrador, sem proxy de upgrade e sem voto de governança que possa congelar resgates — propriedades especificadas de um sistema não implantado, não propriedades demonstradas hoje. Forced exit para a L1 sob censura do sequenciador é um requisito de design, não um recurso funcionando: a remediação acrescentou em emulação uma fila de resgate forçado acessível a qualquer detentor, com relógio em blocos (1.008 blocos) e FIFO, mas prova de inclusão na L1 e saída em rollup real não foram demonstradas; resistência à censura continua conjectura plausível, não propriedade.

O oráculo é o último ponto de confiança, e ele é minimizado, não escondido: **5 de 7 oráculos independentes** precisam assinar o mesmo preço (Schnorr com limiar FROST), usando um TWAP de 1 hora dos preços à vista de quatro grandes corretoras spot (fontes A–D nestes documentos; os endpoints públicos exatos estão no código do protótipo do oráculo, porque código precisa chamar algo real).

## Exemplo trabalhado — verificado por simulação

Emitir **US$ 10.000 em SATD com BTC a US$ 90.000**:

- Você trava **0,111111 BTC**. O provedor de hedge trava **0,111111 BTC**. Total travado: 0,222222 BTC (US$ 20.000).
- BTC cai 10% para **US$ 81.000**: você fica com **0,123457 BTC = US$ 10.000**. O provedor fica com 0,098765 BTC = US$ 8.000 (**-20%**).
- BTC sobe 10% para **US$ 99.000**: você fica com **0,101010 BTC = US$ 10.000**. O provedor fica com 0,121212 BTC = US$ 12.000 (**+20%**).
- BTC cai 50% para **US$ 45.000**: você fica com todos os 0,222222 BTC = US$ 10.000. O provedor fica com US$ 0.
- BTC sobe 100% para **US$ 180.000**: você fica com 0,055556 BTC = US$ 10.000. O provedor fica com US$ 30.000 (+200%).

Na liquidação simulada, você permanece em US$ 10.000 dentro do intervalo do DLC de [0,5x, 2,0x] o preço de entrada. Os rolls são programados a cada 7 dias, ou antecipados a ±30%, para evitar a borda — um cronograma, não uma garantia: um gap de preço, congestionamento de taxas ou um provedor de hedge ausente ainda podem levar um vault até a borda ou além dela antes de o roll acontecer. No mercado lateral simulado (BTC US$ 90.000 → 99.000 → 81.000 → 90.000), você permanece em US$ 10.000 sem volatility decay.

## Taxas

Para US$ 10.000 em 30 dias:

| Taxa | Alíquota | Custo |
|---|---|---|
| Mint | 0,10% | US$ 10,00 |
| Taxa de estabilidade para o provedor de hedge | 3,00% ao ano só como referência — negociada por ciclo, pré-financiada num buffer em BTC, 0 é legal | US$ 24,66 |
| Redeem | 0,10% | US$ 10,00 |
| **Total** | | **US$ 44,66** |

Um fundo de seguro tem como meta 10,5% da oferta em BTC, financiado pelas taxas, para cobrir gap crashes. Se ele se esgotar, qualquer déficit restante é dividido pro-rata pelos detentores no resgate — um haircut transparente, declarado desde o início, e não um bailout escondido.

Dois achados da simulação de vários rolls (§6.4, §8.1 do whitepaper): em uma tendência de baixa sustentada, o hedge provider precisa injetar US$ 6.000 por perna de -30% em um vault de US$ 10.000 — sem limite, US$ 28.000 injetados após três pernas, com P&L líquido de -US$ 18.000 — e o fundo leva 5,8–17,5 anos para se formar só com a receita de taxas, então ele precisa ser constituído até a meta de 10,5% antes de o teto de oferta subir acima de US$ 100.000.

## Limites honestos

SATD é **trust-minimized (confiança minimizada), e não 100% trustless**. Essa afirmação seria falsa para qualquer peg em dólar, porque o preço do dólar é um dado externo. A confiança residual é:

- **Conluio ou falha dos oráculos** — um limiar de oráculos assinando o mesmo preço falso poderia roubar até o limite do intervalo do DLC; como especificada, a grade de resultados com assinantes designados também tolera menos oráculos offline do que "5-de-7" sugere, e como sete oráculos concordam em bytes de preço idênticos não era especificado.
- **O buraco da fungibilidade** — uma CET paga endereços fixos das partes originais. Sem um mecanismo executável ligando a queima do token ao pagamento na L1, o direito de um detentor secundário e a extinção de tokens liquidados são contabilidade, não imposição do Bitcoin.
- **Caudas, defasagem e liveness** — movimentos de gap fora de [0,5x, 2,0x], defasagem do TWAP num crash rápido, abandono do provedor de hedge, exaustão do fundo de seguro, congestionamento de taxas e censura do sequenciador podem, cada um, quebrar a paridade ou travar uma saída sem atacante e sem bug.
- **Custódia ainda não eliminada pelo design** — quem detém as chaves do fundo de seguro e o que um detentor de BULL2 negociável pode executar contra o provedor de hedge de registro estão em aberto; "sem custodiante" não é verdade dessas peças hoje.
- **Um bug crítico** no código do DLC, do ZK rollup ou do BitVM2 — nada auditado externamente — e, num horizonte de décadas, um computador quântico criptograficamente relevante (whitepaper §10.1).

Também não há implantação ativa, auditoria nem garantia de que os números se mantenham em produção. Tetos de oferta que sobem (US$ 100 mil, depois US$ 1 mi, depois US$ 10 mi) só após auditorias e histórico operacional limpo contradizem imutabilidade simples, a menos que as condições de avanço sejam elas próprias código autônomo e verificável on-chain — essa máquina de estados é factível, mas não implementada, e juízos humanos ("histórico limpo", um post-mortem) não viram autônomos por redação. Ver [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md) §10–§12 para riscos e roadmap.

## Rodar a simulação

A matemática de pagamento do whitepaper (§4.3, §5.2, §5.3, §5.4, §5.5, §5.6, §5.7, §6.2, §6.3, §6.4, §6.5, §7.4, §7.5, §8, §8.1) é verificada por `simulate.py` e coberta por uma suíte de testes em `tests/test_simulate.py` (133 testes, só biblioteca padrão; Python 3.10 ou mais novo). Sem chamadas de rede, sem fundos reais. As mesmas cinco linhas de liquidação da §8 também são reproduzidas em satoshis inteiros pelo protótipo Rust (`prototype/satd-vault`, 98 testes) — ver [PHASE1_PLAN.md](PHASE1_PLAN.md) WP2.

```bash
python3 simulate.py --quick   # primeira olhada, cerca de um segundo
python3 simulate.py           # rodada completa de referência (Monte Carlo)
python3 -m unittest discover -s tests -v
```

Ele imprime a tabela de liquidação (US$ 81 mil / 99 mil / 45 mil / 180 mil / 117 mil), o rollover em duas pernas (US$ 90 mil → 117 mil → 81 mil), o caminho lateral de 30 dias e o total de taxas de US$ 44,66 — todos iguais aos do whitepaper. Ele também imprime a tabela de gap crash da §8: o fundo de seguro de 10,5% em BTC cobre um gap crash até US$ 42.755 (-52,5%) a partir de uma entrada a US$ 90.000; um gap até US$ 40.000 deixa um haircut de 6,44% depois que o fundo paga, e um gap até US$ 30.000 deixa um haircut de 29,83%. A cadeia de vários rolls da §6.4 (três pernas de -30%: HP injeta US$ 28.000, P&L líquido de -US$ 18.000) e a tabela de formação/recomposição do fundo da §8.1 (meta de 10,5% em 5,83–17,50 anos, conforme o giro) também são impressas. A comparação de mitigações da defasagem da §5.4 também é impressa: numa hora de crash de -30%, o TWAP de 15 minutos reduz a perda do usuário de 17,65% para 5,08%, o spot do fim da janela para 0,00%, e a nova atestação só ajuda se o preço parar de cair ou se recuperar. Mais dois achados também são impressos: o atraso do circuit breaker da §5.6 (o disjuntor de 20% lê um TWAP, então a leitura dentro da janela precisa de um movimento do spot de ±40% na hora e nunca dispara num crash de -30%/h, enquanto a leitura hora contra hora dispara na segunda verificação horária) e a robustez da mediana da §5.7 (uma fonte de preço ruim não consegue mover a mediana atestada, duas podem distorcê-la em 1,00% sem acionar o descarte de 1%, três são donas dela, e uma divisão 2-2 com fontes congeladas agora não produz preço nenhum, fail closed — o fallback antigo atestava US$ 76.500 no caso do crash). Um terceiro achado também é impresso: o custo do roll da §6.5 — rolls são gratuitos por decisão (17/12/2026), que é o que a tabela de US$ 44,66 da §7.4 assume; as leituras cobradas são contrafactuais (redeem+mint: US$ 130,37 por 30 dias, meta do fundo em 1,81 ano em vez dos 17,50 reais com giro zero). Rolls medidos na L1: v1 sequencial 632 vB (US$ 11,38 a 20 sats/vB, vault econômico mínimo US$ 118.636 com orçamento de 0,50%/ano), v2 guardado 339 vB em regtest (US$ 6,10, mínimo US$ 63.635, um piso até as saídas do buffer serem fiadas); ~275 vB continua conjectura.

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
| [tests/test_simulate.py](tests/test_simulate.py) | Suíte de testes da matemática de pagamento, cadeia de rolls, taxas, fundo de seguro, defasagem do oráculo, mitigações da defasagem, atraso do gatilho de roll, quantização das CETs, economia do hedge provider, atraso do circuit breaker, robustez da mediana e custo do roll (133 testes) |
| [tests/test_signet_env.py](tests/test_signet_env.py) | Suíte de testes da verificação de ambiente do WP1 (5 testes) |
| [tests/test_check_docs.py](tests/test_check_docs.py) | Suíte de testes da verificação de consistência da documentação: a contagem de testes declarada de cada suíte Python e do vault Rust é exigida nos dois idiomas do README, âncoras, paridade das tabelas inglês/português, contagens narrativas e contradições corrigidas também são verificadas (13 testes) |
| [prototype/satd-vault](prototype/satd-vault) | Crate Rust (WP2): `VaultTerms`, a grade de 301 CETs em satoshis inteiros, agregação de chaves MuSig2, assinaturas adaptadoras e o construtor manual de transações CET com o sighash BIP-341 real, mais o vault guardado v2 (chave NUMS, folha de guardas 5-de-7, 603 resultados com caudas, escrow, refunds com timelocks decrescentes) provado em regtest do Bitcoin Core, mais o bond dos juízes com stake (declarações de dever EOTS, slashing de equivocação pré-assinado, expiração CLTV) também provado em regtest (98 testes) |
| [prototype/RUST_DLC_EVALUATION.md](prototype/RUST_DLC_EVALUATION.md) | Avaliação do rust-dlc 0.8: compila como `dlc`, não compila como `dlc-manager` no Rust estável atual, e sua maquinaria de CETs é baseada em ECDSA, não no desenho Taproot/Schnorr da especificação |
| [scripts/check_signet_env.py](scripts/check_signet_env.py) | Verificação de ambiente do WP1: informa quais pré-requisitos da Signet estão presentes na máquina |
| [scripts/check_docs.py](scripts/check_docs.py) | Verificação de consistência da documentação: links relativos, contagens de testes declaradas no README e documentos obrigatórios linkados |
| [prototype/WP1_ENVIRONMENT.md](prototype/WP1_ENVIRONMENT.md) | Preparação do WP1: resultado da verificação de ambiente, passos de instalação, regras de faucet e de chaves |
| [DECISIONS.md](DECISIONS.md) | Registro de decisões de 15/12/2026 (em inglês): rollup, BULL2, atraso do oráculo |
| [AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md) | Registro de remediação da auditoria (17/12/2026, em inglês): achados, classificação (provado / factível e implementado / conjectura plausível / impossível hoje) e estado |
| [prototype/remediation/GUARDED_VAULT.md](prototype/remediation/GUARDED_VAULT.md) | Design do vault guardado v2 (em inglês): folha anti-conluio, modelo de confiança, caudas, refunds, pesos medidos e as lacunas de integração nomeadas |
| [prototype/remediation/BONDED_JUDGES.md](prototype/remediation/BONDED_JUDGES.md) | Juízes com stake (17/12/2026, em inglês): stake e slashing de equivocação sem permissão no Bitcoin, provado em regtest; exatamente o que a punição alcança (roubo e preço falso, não), dimensionamento do stake, embrulhado custodial contra com bond contra tribunal híbrido, custos L1/L2/cadeia rápida e as lacunas de integração nomeadas |
| [prototype/remediation/SECURITY_PROFILE.md](prototype/remediation/SECURITY_PROFILE.md) | Segurança é o produto (17/12/2026, em inglês): nenhum SATD sem cobertura integral do que o roubo alcança, stake como teto de supply, a miragem do teto por época recusada por teste de coalizão paciente, 13 de 15 em shards disjuntos a EXEMPLO de 17,308%/ano de taxa de stake (6,923% com yield de EXEMPLO e com risco), comparáveis de mercado com data, e o que o projeto recusa fazer para parecer barato |
| [prototype/remediation/THEFT_TRIBUNAL.md](prototype/remediation/THEFT_TRIBUNAL.md) | O tribunal do roubo (17/12/2026, em inglês): roubo como pertencimento a um conjunto — os txids autorizados comprometidos antes do financiamento, uma prova SPV do Bitcoin de um gasto fora do conjunto, a witness nomeando quem assinou; ensaiado de ponta a ponta em regtest do Core mais uma cadeia local (juízes que assinaram punidos, juízes silenciosos intocados, vítimas pagas até o wei), gás medido, e o preço honesto (uma garantia na cadeia do tribunal, EXEMPLO de 24,725%/ano com margem de 30%) e os limites (escrow e preço falso ainda fora, janela de contestação de 18 dias em que uma cadeia honesta mais pesada derruba um fork protocolado, escrow ainda fora) |
| [prototype/judges](prototype/judges) | Economia e variantes dos juízes com stake: o que uma coalizão pode tomar e o stake que supera isso, capital por US$ 1 por arquitetura, simulação de embrulhado com custodiante com bond e de tribunal híbrido, gás de contrato medido contra preços observados com data, contratos locais incluindo o verificador SPV do Bitcoin, o relay de headers e o tribunal do roubo, o gás medido e a aritmética de prazos do tribunal, mais o gate de segurança com cobertura integral (61 testes) |
| [OPERATIONS.md](OPERATIONS.md) | Manual do operador (em inglês): mapa de componentes, comandos de teste verificados, persistência/backup/restauração de estado, roteiros de incidente (circuit breaker, defasagem do oráculo/níveis de fallback, saque do fundo de seguro/haircut, forced exit, estado corrompido, recuperação de nonce queimado), regras de manuseio de chaves, sinais de monitoramento e a checklist de prontidão pré-mainnet pós-v1.0 |
| [prototype/frost](prototype/frost) | Protótipo do oráculo de limiar da Fase 2: assinatura FROST (chaves por nível — normal 5-de-7 / estresse 6-de-7 / fallback 4-de-7), DKG por nível com adjudicação de reclamações integrada ao transporte (evidência por revelação do dealer, tetos de revelação, broadcasts julgados no coordenador e em cada endpoint, acordo de digest de veredito de todos os participantes antes da finalização) e camada de transporte/sessão (shares da rodada 2 criptografadas, coordenador sem poder descriptografá-las), coordenador de sessão de assinatura, evidência de preço da atestação v2 e atestação de resultado por nível (anúncios de nonce pré-financiamento, pontos adaptadores das CETs, registros duráveis de queima opt-in), tudo sobre canais autenticados em que cada assinante detém só a própria share, agora também sobre framing TCP por socket comprovado em loopback (prefixo de comprimento, prazos, fail-closed; não é transporte de produção), com sessões completas de assinatura, DKG, evidência e resultado conduzidas sobre sockets loopback nos testes, mais resharing proativo (polinômios delta de constante zero, desqualificação por reclamação com teto de revelações, mesma chave de grupo) sobre os canais autenticados entre pares, com acordo de digest do transcript antes da derivação, mais certificados de rotação de chave de identidade do roster assinados pelas duas chaves e encadeados a partir de um roster genesis fixado e adotados por endpoints vivos só entre sessões, opcionalmente persistidos de forma durável com a cadeia reverificada desde a genesis na restauração e protegidos por uma âncora monotônica mantida separadamente, que detecta rollback do arquivo de estado e recupera via importação da cadeia de um par, com todos os adaptadores de aplicação rodando sobre esse endpoint rotacionado durável (454 testes, não auditado) |
| [prototype/cli](prototype/cli) | CLI da Fase 1 e ledger local: conduz um vault por propose/fund/activate/settle/roll/redeem contra um ledger JSON local, só Signet, só contabilidade — nunca detém BTC e não emite token (175 testes) |
| [prototype/satd-oracle](prototype/satd-oracle) | Ferramentas de atestação de oráculo único da Fase 1: registros de anúncio e atestação para o ensaio na Signet (81 testes) |
| [prototype/keeper](prototype/keeper) | Protótipo da política do keeper da Fase 2: política de atestação por nível de limiar, seleção do TWAP de estresse, verificações de auto-roll (99 testes) |
| [prototype/engine](prototype/engine) | Motor emulado do rollup da Fase 2: saldos de SATD, séries de BULL2 negociáveis por vault, divisão de taxas com distribuição da taxa de estabilidade ao provedor de hedge pelo fee sink, fundo de seguro, haircuts, rolls, circuit breaker e o forced exit de 7 dias em centavos inteiros com registro de eventos auditável, além de uma ponte que sincroniza os registros de vault da Fase 1 para o motor, persistência durável de escritor único e intenções de usuário assinadas com proteção contra replay persistidas atomicamente com o ledger (175 testes, só emulação, sem implantação) |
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
