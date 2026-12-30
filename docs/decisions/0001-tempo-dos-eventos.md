# 0001 — Tempo dos eventos

Status: aceita. Data: 28/12/2026.

## Contexto
Caixas operam offline por até 7 dias. O relógio do caixa pode estar errado ou adiantado.
Ordenar eventos apenas por `occurred_at` produz resultados incorretos para cancelamentos,
fechamento de caixa e relatórios.

## Decisão
1. `occurred_at` é informativo: o momento que o caixa registrou. Não é autoridade de ordem.
2. A ordem **dentro de um caixa** é dada por `device_sequence` (contínua, sem lacunas esperadas).
3. A ordem **entre caixas** é dada pelo `received_at` do central (relógio do servidor, gravado
   no recebimento). Este é o registro de referência para comparação entre dispositivos.
4. O central rejeita eventos com `occurred_at` além de 5 minutos no futuro (`CLOCK_IN_FUTURE`).
   Um relógio adiantado não pode reordenar o histórico.
5. Não há validação de passado: eventos antigos (até os 7 dias de operação offline) são aceitos.
6. Todos os tempos são UTC na transmissão; a exibição converte para o fuso da loja.

## Consequências
- Fechamento de caixa e cancelamentos são julgados pela `device_sequence` dentro do caixa.
- Relatórios por dia usam `occurred_at` convertido para o fuso da loja. Eventos de caixas com
  relógio errado podem cair no dia errado até o relógio ser corrigido. Isso é aceito e deve ser
  monitorado (alerta de desvio de relógio na etapa de administração).
- `received_at` depende do momento do envio, não do momento da venda. Entre caixas, a ordem
  "real" só é conhecida com precisão quando ambos os eventos são de caixas sincronizados.

## Alternativas não adotadas
- **Hybrid Logical Clock (HLC):** ordena causalmente entre dispositivos sem depender de relógio.
  Adiado: exige alterar o formato de evento e a assinatura. Reavaliar se houver conflito real entre
  caixas da mesma loja sobre o mesmo agregado.
- **Confiar no relógio do caixa:** rejeitado pelos riscos descritos no contexto.
