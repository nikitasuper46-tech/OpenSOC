#load "Model.fsx"
open Model
let check ok msg = if not ok then failwith msg
let approx a b = abs(a-b) < 0.0000001m
check (scores.Length=6 && scores |> List.forall (fun xs -> xs.Length=7 && List.forall (fun x -> x>=0m && x<=1m) xs)) "Размеры и шкалы"
check (responses.Length=4 && List.forall (fun (x:decimal list) -> x.Length=10) responses) "Анкеты"
check ((probabilities::competence::weights) |> List.forall (fun w -> approx (List.sum w) 1m)) "Нормировка"
check (pairsAlt.Length=15 && List.sum points=15m) "Пары"
check (ranks |> List.forall (fun r -> List.sum r=21m)) "Суммы рангов"
check (ranksOf [5m;4m;4m;3m]=[1m;2.5m;2.5m;4m]) "Равные ранги"
check (List.map (fun i -> (raw i).[1]) ids=[140m;160m;101m;140m;160m;101m]) "Объём"
for i in ids do
    let independent = 0.6m*(meanRows individual).[i] + dot [0.2m;0.1m;0.1m] (quantities i)
    check (approx independent baseValues[i]) "Обобщение оценок"
    check (List.forall (fun x -> 0m<=x && x<=1m) fuzzy[i]) "Вывод"
    check (regrets[i] |> List.forall ((<=) 0m)) "Сожаления"
if not primary then
    check (kendall=Some 0.25m && sums=[9.5m;14.5m;16.5m;10.5m;15.5m;17.5m]) "Ранги в отчёте"
    check (pareto=[0;1;2] && points=[5m;3m;1m;4m;2m;0m]) "Парето и пары"
    check (scenarios |> List.map winners = ["A1";"A2";"A3"]) "Лидеры в тексте"
    for s,j,limit in [1,1,0.3041m;2,2,0.8439m] do
        let a,b = baseValues[0]-baseValues[j], scenarios[s].[0]-scenarios[s].[j]
        let t = a/(a-b)
        let atLimit = blend s t
        check (abs(t-limit)<0.00005m && approx atLimit[0] atLimit[j] && approx atLimit[0] (List.max atLimit)) "Порог смены"
printfn "Проверки пройдены. Базовый выбор по входным данным — %s" (winners baseValues)
