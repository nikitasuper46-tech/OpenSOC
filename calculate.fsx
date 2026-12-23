#load "Model.fsx"
open Model
open System.Globalization
let fmt (x: decimal) = x.ToString("0.####",CultureInfo.InvariantCulture)
let ru (x: decimal) = (fmt x).Replace(".",",")
let cell opt = opt |> Option.map ru |> Option.defaultValue "---"
let emit name text = printfn @"\newcommand{\%s}{%s}" name text
let math text = @"\(" + text + @"\)"
let num name x = emit name ((ru x).Replace(",","{,}"))
let rows name labels data =
    printfn @"\newcommand{\%s}{%%" name
    List.iter2 (fun label values ->
        printfn @"%s \\ \hline%%" (String.concat " & " (label::values))) labels data
    printfn "}"
let alt i = math (sprintf "A_%d" (i+1))
let matrix name labels values = rows name labels (List.map (List.map ru) values)
let byAlt name values = matrix name (List.map alt ids) values
if primary then failwith "Для отдельных анкет используйте make survey-results."
let ks = [for j in 1..4 -> math $"K_{j}"]
let labels = ["Равные";"Статья";"ЕК";"РА";"РМ"]
let showActive m = [for x in m -> [for j,v in List.indexed x -> if spans[j]=0m then "---" else ru v]]
matrix "BallotRows" names responses
byAlt "InputRows" (List.map raw ids)
matrix "SumRows" ks meanRanks
matrix "ExpertRows" labels expertValues
matrix "ScaleRows" labels fixedValues
let byPair = [for a,b in pairs experts -> names[a]+"–"+names[b]]
rows "SpearmanRows" byPair [for a,b in pairs experts -> [for rr in separate -> cell (rho rr a b)] @ [cell (pairP 2 a b)]]
rows "StatsRows" ks
    [for j in dimensions do
        let m = separate[j]
        let u,v = permutation j
        yield [ru (columnTotal m);ru (List.sumBy ties m);cell (concordance m);if concordance m=None then "---" else $"{u}/{v}"]]
matrix "RankCoefRows" ks competence
matrix "JointRows" ks (List.transpose joint)
matrix "RankRows" [for k in ks do for h in names -> k+" "+h] (List.concat separate)
rows "CoefRows" [for k in ks do for name in labels[2..] -> k+" "+name]
    [for h in List.concat runs -> [for x in List.last h -> x.ToString("0.0000000",CultureInfo.GetCultureInfo("ru-RU"))] @ [string(h.Length-1)]]
matrix "KemenyRows" ks [for j in dimensions -> fst comparisons[j] @ [decimal (fst byQuestion.Value[j])]]
matrix "KemenySourceRows" names
    [for e in experts do
        let ds = [for m in ballots -> distance (signRow m[e]) (Array.zeroCreate 15) |> decimal]
        yield ds @ [decimal (fst bySource.Value[e])]]
rows "NormRows" (List.map alt ids) (showActive scores)
matrix "WeightRows" ["Базовый";"Охват";"Резерв"] weights
byAlt "MetricRows" [for i in ids -> [baseValues[i]] @ metrics[i]]
matrix "FlowRows" ["Suricata";"Zeek";"Snort"] [for i in 0..2 -> volume[i] @ retention[i]]
matrix "PayRows" ["Suricata";"Zeek";"Snort"] [for i in 0..2 -> payoffs[i] @ reserve[i]]
matrix "RiskRows" ["Suricata";"Zeek";"Snort"] risk[..2]
matrix "RegretRows" ["Suricata";"Zeek";"Snort"] regrets[..2]
matrix "DecisionRows" ["Suricata";"Zeek";"Snort"] decisions[..2]
byAlt "MultiRows" multi
byAlt "LocalRows" [for row in localResults -> [for v in row do yield v[2];yield v[3]]]
byAlt "TriangleRows" [for r in triangles -> r @ [List.average r]]
byAlt "FuzzyRows" fuzzy
byAlt "PriorityRows" (List.transpose scenarios)
matrix "ControlRows" (["Все"] @ [for n in names -> "Без "+n] @ ["Без K4";"Без K7"])
    ([baseValues] @ (List.map leaveOut experts) @ [noAlerts;greenfield])
let diff i s = scenarios[s].[1]-scenarios[s].[i]
for i in [0;2] do
    let a,b=diff i 0,diff i 2
    emit (if i=0 then "GapSur" else "GapSnort") (sprintf "(0,%s) (1,%s)" (fmt a) (fmt b))
matrix "SavageRows" [for j in 1..7 -> math $"K_{j}"] savageMatrix
let situationNames = ["I";"II";"III"]
let pairLabels a b = [for n in situationNames do yield n+" "+a;yield n+" "+b]
matrix "FrequencyRows" (pairLabels "сумма" "идеал") frequencyBySituation.Value
matrix "CoverageRows" situationNames (bySituation singleWinners[0])
matrix "ReserveRows" situationNames (bySituation singleWinners[1])
let example = trials.Value |> List.find (fun t -> t.Beta=0.5m && t.A1=0.5m && t.A2=0.5m)
byAlt "TrialRows" [for i in ids -> [example.Local[i].[2];example.Local[i].[3];flag(List.contains i admissible);example.Sum[i];example.Distance[i]]]
let trialFirst = List.take 11 trials.Value
matrix "AlphaRows" [for t in trialFirst -> ru t.A1] [for t in trialFirst -> [t.Sum[0];t.Sum[1];t.Distance[0];t.Distance[1]]]
let descriptions =
    ["Анализ системных журналов узла, ранг";"Анализ журналов приложений, ранг"
     "Анализ сетевых пакетов, ранг";"Работа с тревогами датчика, ранг"
     "Охват классов записей, шт."; "Объём потока, МБ/сут";"Число станций для замены агента, шт."]
rows "NamedRows" descriptions [for j in 0..6 -> math $"K_{j+1}" :: List.map ru sourceMatrix[j]]
matrix "RulesRows" principleLabels (List.map selected principles)
matrix "CountRows" ["Отборы"] [ruleTotals]
matrix "ExpandedRows" [for k in ks do for h in names -> k+" "+h] (List.concat ballots)
matrix "OverviewRows" ["Мода";"Центр";"Мамдани"]
    [List.map (fun (t:decimal list) -> t[1]) triangles;List.map List.average triangles;List.map List.last fuzzy]
matrix "PairExampleRows" [for i in ids -> alt i]
    [for i in ids -> [for k in ids -> decimal(sign(ballots[2].[0].[i]-ballots[2].[0].[k]))]]
rows "FullRows" [for j in 1..7 -> math $"K_{j}"] (List.transpose (showActive scores))
