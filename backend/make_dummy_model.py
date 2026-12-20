"""TEST ONLY. Creates a fake liveness model so the plumbing can be tested before the real model is trained.
It simply calls bright images "live" and dark images "fake". It is NOT a fingerprint detector.
Never use it for a demo claim or for results in the report. Needs:  pip install onnx
"""
from pathlib import Path

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper

out = Path(__file__).resolve().parent / "models"
out.mkdir(exist_ok=True)

x = helper.make_tensor_value_info("input", TensorProto.FLOAT, [1, 1, 128, 128])
y = helper.make_tensor_value_info("logits", TensorProto.FLOAT, [1, 2])
nodes = [
    helper.make_node("ReduceMean", ["input"], ["mean"], keepdims=0),                 # average brightness
    helper.make_node("Reshape", ["mean", "shape"], ["mean2"]),
    helper.make_node("Mul", ["mean2", "weights"], ["logits"]),                       # [-5m, +5m]
]
inits = [numpy_helper.from_array(np.array([1, 1], dtype=np.int64), "shape"),
         numpy_helper.from_array(np.array([[-5.0, 5.0]], dtype=np.float32), "weights")]
model = helper.make_model(helper.make_graph(nodes, "dummy_liveness", [x], [y], inits),
                          opset_imports=[helper.make_opsetid("", 13)])
model.ir_version = 7
onnx.checker.check_model(model)
onnx.save(model, str(out / "liveness.onnx"))
(out / "liveness.json").write_text('{"threshold": 0.5, "note": "DUMMY MODEL FOR TESTING ONLY"}')
print("Dummy model written to", out)