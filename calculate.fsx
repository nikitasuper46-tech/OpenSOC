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
let panelIds = names |> List.map (fun x -> if x="Author" then "Автор" else x)
if primary then failwith "Для новых анкет соберите Excel через make survey-results. Выводы в тексте отчёта требуют повторной интерпретации."
matrix "BallotRows" panelIds responses
matrix "WeightRows" ["\\(S_1\\)"; "\\(S_2\\)"; "\\(S_3\\)"] weights
byAlt "NormRows" scores
byAlt "InputRows" (List.map raw ids)
byAlt "UtilityRows" (List.transpose individual)
byAlt "RankRows" (List.transpose (ranks @ [sums;points]))
byAlt "TotalRows" (List.transpose [meanRows individual; baseValues; adjusted; greenfield])
byAlt "ScenarioRows" payoffs
byAlt "RegretRows" regrets
byAlt "RiskRows" risk
byAlt "DecisionRows" decisions
byAlt "RobustRows" (List.transpose [quality;cost;distances])
byAlt "MemberRows" members
byAlt "FuzzyRows" fuzzy
matrix "ControlRows" ["без G1";"без G2";"без G3";"без G4";"G1–G4"] (comparePanels @ [publishedOnly])
matrix "LeaveRows" panelIds (experts |> List.map leaveOut)
matrix "CompetenceRows" ["\\(c_e\\)"; "\\(T_e\\)"] [competence; List.map ties ranks]
rows "CorrRows" panelIds [for i in experts -> [for j in experts -> cell (spearman i j)]]
let pairNames = pairsAlt |> List.map (fun (i,j) -> alt i+", "+alt j)
rows "PairRows" pairNames (votes |> List.map (fun v -> (v @ [List.sum v]) |> List.map ru))
emit "KendallValue" (cell kendall)
num "ConcessionCutoff" cutoff
let delta s j = scenarios[s][0]-scenarios[s][j]
let change s j = delta 0 j/(delta 0 j-delta s j)
for s,j,suffix in [1,1,"Coverage";2,2,"Storage"] do
    num ("Limit"+suffix) (System.Decimal.Round(change s j * 100m,2))
    emit ("Plot"+suffix) (sprintf "(0,%s) (1,%s)" (string (float (delta 0 j))) (string (float (delta s j))))
num "Advantage" (delta 0 1)
num "Expected" risk[0].[1]
printfn @"\newcommand{\ScenarioBars}{%%"
for i in ids do
    let y = fmt (-0.44m*decimal (i+1))
    printfn @"\node[anchor=west,font=\footnotesize] at (0,{%s+0.135}) {%s};" y alternatives[i]
    for s in 0..2 do
        let color = if payoffs[i].[s] = ideal[s] then "teal" else "navy!68"
        printfn @"\cellbar{%s}{%s}{%s}{%s}{%s}" (fmt (3.4m+3.8m*decimal s)) y (fmt payoffs[i].[s]) (payoffs[i].[s].ToString("0.0000",CultureInfo.GetCultureInfo("ru-RU"))) color
printfn "}"
