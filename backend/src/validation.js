function validate(schema, input) {
  const result = schema.safeParse(input);
  if (!result.success) {
    const error = new Error(result.error.issues.map((issue) => issue.message).join(", "));
    error.status = 400;
    throw error;
  }
  return result.data;
}

module.exports = { validate };
