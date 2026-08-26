/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { AllHtmlEntities as Entities } from 'html-entities'
import config from 'config'
import fs from 'node:fs/promises'

import * as challengeUtils from '../lib/challengeUtils'
import { themes } from '../views/themes/themes'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'

const entities = new Entities()

function favicon () {
  return utils.extractFilename(config.get('application.favicon'))
}

function isSafeExpression (code: string): boolean {
  if (!code) return false

  // Check for dangerous keywords or patterns
  const forbiddenPatterns = [
    /\bprocess\b/i,
    /\bglobal\b/i,
    /\brequire\b/i,
    /\bwindow\b/i,
    /\bdocument\b/i,
    /\bthis\b/i,
    /\bconstructor\b/i,
    /\bprototype\b/i,
    /\b__proto__\b/i,
    /\bFunction\b/i,
    /\beval\b/i,
    /\bexec\b/i,
    /\bspawn\b/i,
    /\bfork\b/i,
    /\bmainModule\b/i,
    /\bmodule\b/i,
    /\bexports\b/i,
    /\bimport\b/i,
    /\bfs\b/i,
    /\bchild_process\b/i,
    /\bos\b/i,
    /\bvm\b/i,
    /\bsystem\b/i,
    /\barguments\b/i,
    /\basync\b/i,
    /\bawait\b/i,
    /\bsetTimeout\b/i,
    /\bsetInterval\b/i,
    /\bReflect\b/i,
    /\bProxy\b/i,
    /\bObject\b/i,
    /\bnew\b/i,
    /\bclass\b/i,
    /\bfunction\b/i,
    /\breturn\b/i,
    /\byield\b/i,
    /\bconst\b/i,
    /\blet\b/i,
    /\bvar\b/i
  ]

  for (const pattern of forbiddenPatterns) {
    if (pattern.test(code)) {
      return false
    }
  }

  // Prevent string/hex/octal/unicode escape evasion
  if (code.includes('\\') || code.includes('`')) {
    return false
  }

  // Disallow any property access (bracket or dot notation)
  if (code.includes('[') || code.includes(']')) {
    return false
  }

  // Disallow dot notation property access.
  // We allow '.' only if it's part of a float/decimal number, i.e., followed and preceded by digits.
  if (/(?!\d)\.(?!\d)/.test(code)) {
    return false
  }

  // Disallow any word/identifier followed by parenthesis (function calls),
  // e.g., "foo()".
  if (/\b[a-zA-Z_$][a-zA-Z0-9_$]*\s*\(/.test(code)) {
    return false
  }

  return true
}

export function getUserProfile () {
  return async (req: Request, res: Response, next: NextFunction) => {
    let template: string
    try {
      template = await fs.readFile('views/userProfile.pug', { encoding: 'utf-8' })
    } catch (err) {
      next(err)
      return
    }

    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
    if (!loggedInUser) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress)); return
    }

    let user: UserModel | null
    try {
      user = await UserModel.findByPk(loggedInUser.data.id)
    } catch (error) {
      next(error)
      return
    }

    if (!user) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      return
    }

    let username = user.username

    if (username?.match(/#{(.*)}/) !== null && utils.isChallengeEnabled(challenges.usernameXssChallenge)) {
      req.app.locals.abused_ssti_bug = true
      const code = username?.substring(2, username.length - 1)
      try {
        if (!code || !isSafeExpression(code)) {
          throw new Error('Unsafe or null username expression')
        }
        username = eval(code) // eslint-disable-line no-eval
      } catch (err) {
        username = '\\\\' + username
      }
    } else {
      username = '\\\\' + username
    }

    const themeKey = config.get<string>('application.theme') as keyof typeof themes
    const theme = themes[themeKey] || themes['bluegrey-lightgreen']

    if (username) {
      template = template.replace(/_username_/g, username)
    }
    template = template.replace(/_emailHash_/g, security.hash(user?.email))
    template = template.replace(/_title_/g, entities.encode(config.get<string>('application.name')))
    template = template.replace(/_favicon_/g, favicon())
    template = template.replace(/_bgColor_/g, theme.bgColor)
    template = template.replace(/_textColor_/g, theme.textColor)
    template = template.replace(/_navColor_/g, theme.navColor)
    template = template.replace(/_primLight_/g, theme.primLight)
    template = template.replace(/_primDark_/g, theme.primDark)
    template = template.replace(/_logo_/g, utils.extractFilename(config.get('application.logo')))

    try {
      const pug = (await import('pug')).default
      const fn = pug.compile(template)
      const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`

      challengeUtils.solveIf(challenges.usernameXssChallenge, () => {
        return username && user?.profileImage.match(/;[ ]*script-src(.)*'unsafe-inline'/g) !== null && utils.contains(username, '<script>alert(`xss`)</script>')
      })

      res.set({
        'Content-Security-Policy': CSP
      })

      res.send(fn(user))
    } catch (err) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
    }
  }
}
