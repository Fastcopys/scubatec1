const { createHash } = require("node:crypto");

function buildProductVariants(attributes = [], productImageUrl = "") {
  if (!attributes.length) {
    return [{
      id: "default",
      name: "Estándar",
      optionIds: [],
      imageUrl: productImageUrl,
    }];
  }

  let combinations = [{ options: [] }];
  for (const attribute of attributes) {
    combinations = combinations.flatMap((combination) => attribute.options.map((option) => ({
      options: [...combination.options, {
        attributeId: attribute.id,
        attributeName: attribute.name,
        optionId: option.id,
        optionName: option.name,
        imageUrl: option.imageUrl || "",
      }],
    })));
  }

  return combinations.map(({ options }) => {
    const optionIds = options.map((option) => option.optionId);
    const id = optionIds.length === 1
      ? optionIds[0]
      : createHash("sha256").update([...optionIds].sort().join("|")).digest("hex");
    return {
      id,
      name: options.map((option) => `${option.attributeName}: ${option.optionName}`).join(" · "),
      optionIds,
      imageUrl: options.find((option) => option.imageUrl)?.imageUrl || productImageUrl,
    };
  });
}

module.exports = { buildProductVariants };
