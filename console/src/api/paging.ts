/**
 * Paging for list operations that answer `next_cursor`: the first page asks with the list's own query and no cursor,
 * each later page with the cursor the page before it returned.
 */
export const cursorPaging = <Q extends object>(query: Q) => ({
  initialPageParam: { query },
  getNextPageParam: (page: { next_cursor?: string }) => page.next_cursor,
});
