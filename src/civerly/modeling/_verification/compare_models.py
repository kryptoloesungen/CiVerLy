from civerly import model_options as MO


def _normalise_clauses(model):
    return sorted((sorted(clause), x, z) for clause, x, z in model)


def normalise_clauses(model):
    return sorted(sorted(clause) for clause in model)


def compare_models(m1, m2, o1, o2, t: MO.OPTIMIZATION):

    o_eq = o1 == o2

    match t:
        case MO.OPTIMIZATION.SAT:
            o_eq = o_eq and (normalise_clauses(m1) == normalise_clauses(m2))
        case MO.OPTIMIZATION.MILP:
            o_eq = o_eq and (m1 == m2)

    return o_eq
