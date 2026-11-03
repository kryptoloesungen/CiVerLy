from collections.abc import Callable
from dataclasses import dataclass, field
from functools import singledispatch
from typing import Generic, TypeVar

#
from ..cipher import Cipher
from ..component import Component

# [ Types ]--------------------------------------------------------- *)

ModelT = TypeVar("ModelT")
VarT = TypeVar("VarT")
ObjectiveTermT = TypeVar("ObjectiveTermT")
OptionsT = TypeVar(
    "OptionsT"
)  # idk, in case we want to allow some more options / user options


# [ context ]------------------------------------------------------- *)


@dataclass(slots=True)
class EncodingContext(Generic[ModelT, VarT, ObjectiveTermT, OptionsT]):
    """Mutable state used for encoding a component"""

    # the encoding
    model: ModelT

    # variables
    IN: tuple[VarT, ...]
    OUT: tuple[VarT, ...]

    # `model_options` for some internal parameters passed to the solvers
    # which are not yet saved here
    options: OptionsT

    # replaces `sum_arr_{sat,milp}`
    objective: list[ObjectiveTermT] = field(default_factory=list)

    def __hash__(self):
        return hash(
            (
                self.model,
                tuple(self.IN),
                tuple(self.OUT),
                self.options,
                tuple(self.objective),
            )
        )


# [ encoding ]------------------------------------------------------ *)

# type for a function provided by the user;
# takes as input a component + context,
# mutates the context writing the constraints + objective into it
type EncodingStrategy = Callable[[Component, EncodingContext], None]


@singledispatch
def encode(component: Component, ctx: EncodingContext):
    r"""nil"""
    from .tools import type_name

    raise NotImplementedError(f"no encoder defined for {type_name(component)}.")


# [ special types ]------------------------------------------------- *)

SPECIAL_NODE_T = getattr(Cipher(1, 1, ""), "_Cipher__Special_Node")
