#load "Model.fsx"
open Model

let require message condition = if not condition then failwith message
let close a b = abs(a-b) < 0.0000001m
require "Нужны опубликованные оценки" (names=["G1";"G2";"G3";"G4"])
for j in dimensions do
    for r in separate[j] do require "Сумма рангов" (List.sum r=21m)
    for k in 0..2 do
        let h = runs[j].[k]
        let delta = stepError (List.last h) (List.rev h).[1]
        require "Нет сходимости" (if k=0 then delta<1e-8m else delta<=0.001m)
        for w in h do require "Веса групп" (close (List.sum w) 1m && List.forall ((<) 0m) w)
require "W" ((List.map concordance separate)=[None;None;Some 1m;Some 0.25m])
require "Перестановки" (permutation 2=(3,81) && permutation 3=(3,3))
for a,b in pairs experts do
    require "Корреляция" (rho separate[2] a b = Some 1m && rho separate[3] a b=None)
    require "Парная вероятность" (pairP 2 a b = Some(1m/3m))
require "Слабые порядки" (allOrders.Value |> List.distinctBy fst |> List.length = 4683)
require "Первый этап" ((List.map fst bySource.Value)=[8;16;8;8])
require "Второй этап" (overall.Value=Some(0, [List.replicate 6 1]))
require "Исключение постоянных" (active=[2..6])
for w in weights do require "Сумма весов" (close (List.sum w) 1m)
require "Парето" (pareto=[0;1;2])
require "Выбор" (winners baseValues="A2" && winners (leaveOut 1)="A1" && winners greenfield="A2, A5")
require "Проверка по баллам" (fixedValues |> List.forall (fun u -> winners u="A1"))
require "Произведение" (metrics |> List.forall (fun v -> v[3]=0m))
for t in [0m;0.35m] do require "Лексикографическое правило" (List.last (lexicographic t)=[1])
let gap t = let a = blend 2 t in a[1]-a[2]
let border = gap 0m/(gap 0m-gap 1m)
require "Смена лидера" (close (gap border) 0m && winners (blend 2 (border+0.001m))="A3")
require "Вероятности" (List.sum probabilities=1m)
for i in ids do
    for k in 0..2 do
        let stored = hostVolume + (volume[i].[k]-hostVolume)*retention[i].[k]
        require "Баланс данных" (close stored (min budget volume[i].[k]))
        require "Потери" (close (regrets[i].[k] + payoffs[i].[k]) ideal[k])
    require "Границы" (triangles[i]=List.sort triangles[i] && close triangles[i].[1] baseValues[i])
    let strengths=firing (inputs i)
    require "Сходимость интеграла" (abs(centroid 4000 strengths-fuzzy[i].[5])<0.00002m)
let rejected = try centroid 10 [0m;0m;0m] |> ignore; false with Failure _ -> true
require "Нулевая площадь" rejected
require "Ограничение" (admissible=[0;1;3;4])
printfn "Проверены ранги, сходимость, 4683 порядка, W, нагрузки, чувствительность и нечёткий вывод."
// Для этой выборки два различающихся уровня каждого сетевого признака.
// Инвертируем баллы перед использованием процедуры для минимизируемых рангов.
for matrix in groupScores do
    let x,w,_ = matrix |> List.map (List.map (~-)) |> prepare
    require "Влияние границ шкалы" (List.forall2 close (utility x w.Head) baseValues)
let sweep = trials.Value
require "Наборы параметров" (sweep.Length=1111 && (List.distinct parameterSets).Length=1111)
require "Частоты по правилам" (ruleTotals=[2m;7m;1m;1m;0m;0m])
for t in sweep do
    require "Допуск" (List.forall (fun i -> List.contains i admissible) (t.ByIdeal @ t.BySum))
    require "Выбор по идеалу" (t.ByIdeal=[1])
    require "Выбор по сумме" (t.BySum=(if t.Situation=1 && t.A1=1m then [0] else [1]))
for index,k in [0,0;21,1] do
    let t=sweep[index]

    for i in ids do require "Граница сетки" (close t.Sum[i] multi[i].[k])
let tHL=trial (3,0.5m,0m,1m)
for i in ids do require "Полусумма" (close tHL.Sum[i] multi[i].[2])
printfn "Проверены 1 111 наборов параметров и оба принципа выбора."
