from functools import cache, partial

#
from ....component import (
    AND_CVL,
    C_CVL,
    ROT_AND_CVL,
    XOR_CVL,
    ModAdd_CVL,
    RotateLayer_CVL,
)

#
from ...tools import (
    _build_linear_equations,
    _get_transition_table_linear,
)

#
from ..core import _AND_SBOX, SATContext
from ..strategy import (
    encode_const_xor,  # noqa: F401
    encode_id,  # noqa: F401
    encode_permute_layer,  # noqa: F401
    encode_special_node,  # noqa: F401
)
from ..tools import (
    _encode_abg_helper,
    _encode_and,
    _encode_linear_layer,
    _encode_sbox_direct,
    _encode_sbox_espresso,
    _encode_xor_dummies_linear,
    _encode_xor_equations,
    _parity_equality,
    _precompute_one_bit_and,
    _precompute_one_bit_and_espresso,
)

# [ Utils ]--------------------------------------------------------- *)


# [ C_CVL ]--------------------------------------------------------- *)


def encode_const(component: C_CVL, ctx: SATContext) -> None:

    for variable in ctx.OUT:
        ctx.model.add_clause((-variable, variable))


# [ XOR_CVL ]------------------------------------------------------- *)


def encode_xor(component: XOR_CVL, ctx: SATContext) -> None:
    equations = _parity_equality(component.word_length, ctx.IN, ctx.OUT)
    _encode_xor_equations(ctx, equations)


# [ LinearLayer_CVL ]----------------------------------------------- *)
#
# the goal here is to remove both the Linear vs Differential options
# and to remove Exclude odd vs More dummies options
#
# Since most of the code is the same, right now it is all done with
# a bunch of function call which barely differe from one another,
# so we could think of a better way of implementing it here *shrug*
#


encode_linear_exclude_odd = partial(
    _encode_linear_layer,
    _build_linear_equations,  # build_equations function argument
    _encode_xor_equations,  # encode_equations function argument
)
encode_linear_more_dummies = partial(
    _encode_linear_layer,
    _build_linear_equations,  # build_equations function argument
    _encode_xor_dummies_linear,  # encode_equations function argument
)

# [ SBox_CVL ]------------------------------------------------------ *)

encode_sbox_direct = partial(_encode_sbox_direct, _get_transition_table_linear)
encode_sbox_espresso = partial(_encode_sbox_espresso, _get_transition_table_linear)

# [ AND_CVL ]------------------------------------------------------- *)


# precomputed
@cache
def _get_and_model():
    return _precompute_one_bit_and(*_get_transition_table_linear(_AND_SBOX))


@cache
def _get_and_model_espresso():
    return _precompute_one_bit_and_espresso(*_get_transition_table_linear(_AND_SBOX))


encode_and = partial(_encode_and, _get_and_model)
encode_and_espresso = partial(_encode_and, _get_and_model_espresso)

# [ ModAdd_CVL ]---------------------------------------------------- *)


def encode_mod_add(component: ModAdd_CVL, ctx: SATContext) -> None:
    n = component.word_length
    alpha, beta, gamma, PROB = _encode_abg_helper(ctx, n)

    # PROB[0] == 0
    ctx.model.add_clause((-PROB[0],))

    # alpha[0] + beta[0] + gamma[0] + PROB[1] == 0
    ctx.model.add_clause((alpha[0], beta[0], gamma[0], -PROB[1]))
    ctx.model.add_clause((alpha[0], beta[0], -gamma[0], PROB[1]))
    ctx.model.add_clause((alpha[0], -beta[0], gamma[0], PROB[1]))
    ctx.model.add_clause((-alpha[0], beta[0], gamma[0], PROB[1]))
    ctx.model.add_clause((alpha[0], -beta[0], -gamma[0], -PROB[1]))
    ctx.model.add_clause((-alpha[0], beta[0], -gamma[0], -PROB[1]))
    ctx.model.add_clause((-alpha[0], -beta[0], gamma[0], -PROB[1]))
    ctx.model.add_clause((-alpha[0], -beta[0], -gamma[0], PROB[1]))

    # alpha[j+1] + beta[j+1] + gamma[j+1] + PROB[j+1] + PROB[j+2] == 0
    # for j in range(0, n-2)
    for j in range(1, n - 1):
        # From LinearLayer_CVL:
        ctx.model.add_clause((alpha[j], beta[j], gamma[j], PROB[j], -PROB[j + 1]))
        ctx.model.add_clause((alpha[j], beta[j], gamma[j], -PROB[j], PROB[j + 1]))
        ctx.model.add_clause((alpha[j], beta[j], -gamma[j], PROB[j], PROB[j + 1]))
        ctx.model.add_clause((alpha[j], -beta[j], gamma[j], PROB[j], PROB[j + 1]))
        ctx.model.add_clause((-alpha[j], beta[j], gamma[j], PROB[j], PROB[j + 1]))
        ctx.model.add_clause((alpha[j], beta[j], -gamma[j], -PROB[j], -PROB[j + 1]))
        ctx.model.add_clause((alpha[j], -beta[j], gamma[j], -PROB[j], -PROB[j + 1]))
        ctx.model.add_clause((alpha[j], -beta[j], -gamma[j], PROB[j], -PROB[j + 1]))
        ctx.model.add_clause((alpha[j], -beta[j], -gamma[j], -PROB[j], PROB[j + 1]))
        ctx.model.add_clause((-alpha[j], beta[j], gamma[j], -PROB[j], -PROB[j + 1]))
        ctx.model.add_clause((-alpha[j], beta[j], -gamma[j], PROB[j], -PROB[j + 1]))
        ctx.model.add_clause((-alpha[j], beta[j], -gamma[j], -PROB[j], PROB[j + 1]))
        ctx.model.add_clause((-alpha[j], -beta[j], gamma[j], PROB[j], -PROB[j + 1]))
        ctx.model.add_clause((-alpha[j], -beta[j], gamma[j], -PROB[j], PROB[j + 1]))
        ctx.model.add_clause((-alpha[j], -beta[j], -gamma[j], PROB[j], PROB[j + 1]))
        ctx.model.add_clause((-alpha[j], -beta[j], -gamma[j], -PROB[j], -PROB[j + 1]))

    scale = 10**ctx.options.sat_precision
    for i in range(n):
        ctx.model.add_clause((alpha[i], -gamma[i], PROB[i]))
        ctx.model.add_clause((-alpha[i], gamma[i], PROB[i]))
        ctx.model.add_clause((beta[i], -gamma[i], PROB[i]))
        ctx.model.add_clause((-beta[i], gamma[i], PROB[i]))

        ctx.objective.append((scale, PROB[i]))


# ----------------------------------------------------------------- *)


def encode_rot_and(component: ROT_AND_CVL, ctx: SATContext) -> None:
    from ..core import get_context

    w = component.word_length

    rot_c = RotateLayer_CVL(w, component.r, name="rot_comp")
    rot_ctx = get_context(rot_c, ctx.options)

    and_c = AND_CVL(w, name="and_comp")
    and_ctx = get_context(and_c, ctx.options)

    from ...core import encode

    encode(and_c, and_ctx)
    encode(rot_c, rot_ctx)

    # copy both sub-SATs, ROT[v] (AND[v]) is the copy of variable v
    # of rot_sat (and_sat)
    ROT = ctx.model.new_variable(name="ROT")
    AND = ctx.model.new_variable(name="AND")
    ctx.model.append(rot_ctx.model, ROT)
    ctx.model.append(and_ctx.model, AND)

    for i in range(w):
        rot_in = ROT[rot_ctx.IN[i]]
        rot_out = ROT[rot_ctx.OUT[i]]
        and_in = AND[and_ctx.IN[i]]
        and_in_rot = AND[and_ctx.IN[i + w]]
        and_out = AND[and_ctx.OUT[i]]

        # branching ctx.model_IN --> (rot_comp.SAT_IN, and_comp.SAT_IN)
        ctx.model.add_clause((ctx.IN[i], rot_in, -and_in))
        ctx.model.add_clause((ctx.IN[i], -rot_in, and_in))
        ctx.model.add_clause((-ctx.IN[i], rot_in, and_in))
        ctx.model.add_clause((-ctx.IN[i], -rot_in, -and_in))

        # rot_comp.SAT_OUT --> and_comp.SAT_IN
        ctx.model.add_clause((-rot_out, and_in_rot))
        ctx.model.add_clause((rot_out, -and_in_rot))

        # and_comp.SAT_OUT --> ctx.model_OUT
        ctx.model.add_clause((-and_out, ctx.OUT[i]))
        ctx.model.add_clause((and_out, -ctx.OUT[i]))

    ctx.objective.extend((factor, AND[entry]) for factor, entry in and_ctx.objective)
